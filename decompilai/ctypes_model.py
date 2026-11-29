"""A small model of the C types the checker supports.

Types come from clang's JSON syntax tree (`qualType` strings). Supported:
integer, char, bool, float and double scalars, and pointers to those (any
depth). Anything with arrays, function pointers, structs, unions or void
pointees raises Unsupported.
"""

import json
import re
import subprocess
from dataclasses import dataclass
from typing import Optional


class Unsupported(Exception):
    pass


# name -> (kind, bits, signed)
_BASES = {
    "char": ("char", 8, True),
    "signed char": ("int", 8, True),
    "unsigned char": ("int", 8, False),
    "short": ("int", 16, True),
    "short int": ("int", 16, True),
    "signed short": ("int", 16, True),
    "unsigned short": ("int", 16, False),
    "unsigned short int": ("int", 16, False),
    "int": ("int", 32, True),
    "signed": ("int", 32, True),
    "signed int": ("int", 32, True),
    "unsigned": ("int", 32, False),
    "unsigned int": ("int", 32, False),
    "long": ("int", 64, True),
    "long int": ("int", 64, True),
    "signed long": ("int", 64, True),
    "unsigned long": ("int", 64, False),
    "unsigned long int": ("int", 64, False),
    "long long": ("int", 64, True),
    "long long int": ("int", 64, True),
    "signed long long": ("int", 64, True),
    "unsigned long long": ("int", 64, False),
    "unsigned long long int": ("int", 64, False),
    "_Bool": ("bool", 8, False),
    "bool": ("bool", 8, False),
    "float": ("float", 32, True),
    "double": ("float", 64, True),
    "void": ("void", 0, False),
}


@dataclass(frozen=True)
class CType:
    kind: str  # int, char, bool, float, void, ptr
    bits: int = 0
    signed: bool = False
    pointee: Optional["CType"] = None
    const_pointee: bool = False

    @property
    def key(self) -> str:
        if self.kind == "ptr":
            return "P" + ("c" if self.const_pointee else "") + self.pointee.key
        return f"{self.kind[0]}{self.bits}{'s' if self.signed else 'u'}"

    @property
    def is_string(self) -> bool:
        return self.kind == "ptr" and self.pointee.kind == "char"

    def c_name(self) -> str:
        """A spelling without qualifiers, for harness variables."""
        if self.kind == "ptr":
            return self.pointee.c_name() + "*"
        if self.kind == "char":
            return "char"
        if self.kind == "bool":
            return "_Bool"
        if self.kind == "void":
            return "void"
        if self.kind == "float":
            return "float" if self.bits == 32 else "double"
        base = {8: "char", 16: "short", 32: "int", 64: "long long"}[self.bits]
        return ("signed " if self.signed else "unsigned ") + base


def parse_type(text: str) -> CType:
    s = text.replace("__restrict", " ").replace("restrict", " ")
    if any(c in s for c in "()[]"):
        raise Unsupported(f"type {text!r}")
    if any(w in s.split() for w in ("struct", "union", "enum")):
        raise Unsupported(f"type {text!r}")
    first_star = s.find("*")
    const_pointee = first_star >= 0 and "const" in s[:first_star].split()
    words = [w for w in s.replace("*", " ").split() if w not in ("const", "volatile")]
    name = " ".join(words)
    if name not in _BASES:
        raise Unsupported(f"type {text!r}")
    kind, bits, signed = _BASES[name]
    t = CType(kind, bits, signed)
    for level in range(s.count("*")):
        t = CType("ptr", pointee=t, const_pointee=const_pointee and level == 0)
    if t.kind == "ptr":
        inner = t
        while inner.kind == "ptr":
            inner = inner.pointee
        if inner.kind == "void":
            raise Unsupported(f"void pointer {text!r}")
    return t


@dataclass
class Signature:
    name: str
    ret_qual: str
    ret: CType
    params_qual: list
    params: list


def _qual(node) -> str:
    t = node.get("type", {})
    return t.get("desugaredQualType") or t.get("qualType", "")


def read_signature(path: str, func: str) -> Signature:
    """Read the definition of `func` from a C file with clang's JSON dump."""
    proc = subprocess.run(
        ["clang", "-std=gnu11", "-w", "-fsyntax-only", "-Xclang", "-ast-dump=json", path],
        capture_output=True,
        text=True,
    )
    if proc.returncode != 0:
        raise Unsupported("original does not parse: " + proc.stderr.strip()[:300])
    tree = json.loads(proc.stdout)
    for decl in tree.get("inner", []):
        if decl.get("kind") != "FunctionDecl" or decl.get("name") != func:
            continue
        inner = decl.get("inner", [])
        if not any(n.get("kind") == "CompoundStmt" for n in inner):
            continue
        fn_shown = decl["type"]["qualType"]
        fn_plain = decl["type"].get("desugaredQualType", fn_shown)
        ret_qual = fn_shown[: fn_shown.index("(")].strip()
        ret_plain = fn_plain[: fn_plain.index("(")].strip()
        params = [n for n in inner if n.get("kind") == "ParmVarDecl"]
        if decl.get("variadic"):
            raise Unsupported("variadic function")
        quals = [_qual(p) for p in params]
        shown = [p["type"]["qualType"] for p in params]
        ret = parse_type(ret_plain) if ret_plain != "void" else CType("void")
        return Signature(func, ret_qual, ret, shown, [parse_type(q) for q in quals])
    raise Unsupported(f"no definition of {func}")


def read_signature_decl(text: str, func: str, prelude: str = None) -> Signature:
    """A signature given as a C declaration, e.g. "int func0(const char *s)".

    In binary mode the signature does not come from the original's source
    (in real use it is e.g. Ghidra's guess). Typedefs are resolved, so the
    harness can spell the types without the header that defined them;
    `prelude` is a header to parse the declaration with (e.g. Ghidra's types).
    """
    import os
    import tempfile

    head = f'#include "{prelude}"\n' if prelude else ""
    head += "#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n"
    with tempfile.TemporaryDirectory(prefix="vdec-sig-") as d:
        path = os.path.join(d, "sig.c")
        with open(path, "w") as f:
            f.write(head + text.strip().rstrip(";") + ";\n")
        proc = subprocess.run(
            ["clang", "-std=gnu11", "-w", "-fsyntax-only", "-Xclang", "-ast-dump=json", path],
            capture_output=True, text=True)
    if proc.returncode != 0:
        raise Unsupported("signature does not parse: " + proc.stderr.strip()[:300])
    tree = json.loads(proc.stdout)
    typedefs = {d["name"]: d["type"].get("desugaredQualType") or d["type"]["qualType"]
                for d in tree.get("inner", []) if d.get("kind") == "TypedefDecl"}

    def resolve(t):
        for _ in range(8):  # typedefs of typedefs
            new = re.sub(r"\b[A-Za-z_]\w*\b", lambda m: typedefs.get(m.group(0), m.group(0)), t)
            if new == t:
                break
            t = new
        return t

    for decl in reversed(tree.get("inner", [])):
        # A function given by address (stripped binary): the declaration's name
        # does not matter, and the harness of the candidate uses that name.
        if decl.get("kind") != "FunctionDecl" or (decl.get("name") != func
                                                  and not func.startswith("0x")):
            continue
        if decl.get("variadic"):
            raise Unsupported("variadic function")
        fn = decl["type"].get("desugaredQualType") or decl["type"]["qualType"]
        ret_text = resolve(fn[: fn.index("(")].strip())
        params = [n for n in decl.get("inner", []) if n.get("kind") == "ParmVarDecl"]
        quals = [resolve(_qual(p)) for p in params]
        ret = parse_type(ret_text) if ret_text != "void" else CType("void")
        return Signature(decl["name"], ret_text, ret, quals, [parse_type(q) for q in quals])
    raise Unsupported(f"no declaration of {func} in the signature")
