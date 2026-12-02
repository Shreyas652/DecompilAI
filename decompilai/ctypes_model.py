"""A small model of the C types the checker supports.

Types come from clang's JSON syntax tree (`qualType` strings). Supported:
integer, char, bool, float and double scalars, and pointers to those (any
depth). Anything with arrays, function pointers, structs, unions or void
pointees raises Unsupported.

Opt-in (`structs=True` in read_signature): structs reached through pointers,
including self-referential ones (lists, trees). Their fields may be scalars,
enums, pointers, nested structs and one-dimensional arrays of those; unions,
bit-fields, function pointers and flexible array members stay unsupported, as
do structs passed or returned by value. The struct definitions are copied from
the original's source into the harness (`Signature.type_decls`).
"""

import json
import os
import re
import subprocess
from dataclasses import dataclass, field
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
    kind: str  # int, char, bool, float, void, ptr; opt-in: struct, array
    bits: int = 0
    signed: bool = False
    pointee: Optional["CType"] = None  # also the element type of an array
    const_pointee: bool = False
    tag: str = ""  # struct: its spelling in C ("struct node", or a typedef name)
    count: int = 0  # array: number of elements

    @property
    def key(self) -> str:
        if self.kind == "ptr":
            return "P" + ("c" if self.const_pointee else "") + self.pointee.key
        if self.kind == "struct":
            return "R_" + re.sub(r"\W", "_", self.tag)
        if self.kind == "array":
            return f"A{self.count}" + self.pointee.key
        return f"{self.kind[0]}{self.bits}{'s' if self.signed else 'u'}"

    @property
    def is_string(self) -> bool:
        return self.kind == "ptr" and self.pointee.kind == "char"

    def c_name(self) -> str:
        """A spelling without qualifiers, for harness variables."""
        if self.kind == "ptr":
            return self.pointee.c_name() + "*"
        if self.kind == "struct":
            return self.tag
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


@dataclass
class Record:
    """A struct definition: its fields, or why it is unsupported."""
    tag: str
    fields: list = field(default_factory=list)  # [(name, CType)]
    unsupported: str = ""


class TypeTable:
    """The structs of one source file (opt-in struct support).

    `alias` maps clang's desugared spelling ("struct node", "struct (unnamed
    struct at f.c:1:9)") to the spelling the harness uses; `records` holds the
    fields by that spelling."""

    def __init__(self):
        self.alias = {}
        self.records = {}


def _strip_quals(s: str) -> str:
    return " ".join(w for w in s.split() if w not in ("const", "volatile"))


def parse_type(text: str, types: TypeTable = None) -> CType:
    s = text.replace("__restrict", " ").replace("restrict", " ")
    if types is not None:
        t = _parse_type_table(s, text, types)
        if t is not None:
            return t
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


def _parse_type_table(s: str, text: str, types: TypeTable) -> Optional[CType]:
    """Struct and enum types (opt-in); None for anything parse_type handles."""
    first_star = s.find("*")
    base = _strip_quals(s[:first_star] if first_star >= 0 else s)
    if base.startswith("enum "):
        t = CType("int", 32, True)
    elif base in types.alias:
        t = CType("struct", tag=types.alias[base])
    elif base.startswith(("struct ", "union ")):
        raise Unsupported(f"type {text!r}")
    elif base == "void" and first_star >= 0:
        # void *: an untyped buffer, generated and compared as bytes.
        t = CType("int", 8, False)
    else:
        return None
    rest = s[first_star:] if first_star >= 0 else ""
    if any(c in rest for c in "()[]"):
        raise Unsupported(f"type {text!r}")
    const_pointee = first_star >= 0 and "const" in s[:first_star].split()
    for level in range(rest.count("*")):
        t = CType("ptr", pointee=t, const_pointee=const_pointee and level == 0)
    return t


def _parse_field(qual: str, types: TypeTable) -> CType:
    """A struct field's type: parse_type's, plus one-dimensional arrays."""
    m = re.fullmatch(r"(.*?)\s*\[(\d+)\]", qual.strip())
    if m:
        el = parse_type(m.group(1), types)
        if int(m.group(2)) <= 0 or int(m.group(2)) > 4096:
            raise Unsupported(f"array field {qual!r}")
        return CType("array", pointee=el, count=int(m.group(2)))
    return parse_type(qual, types)


@dataclass
class FuncDecl:
    """A function of the original's source file other than the one checked."""
    name: str
    defined: bool
    ret_qual: str = ""
    params_qual: list = field(default_factory=list)
    variadic: bool = False
    implicit: bool = False


@dataclass
class Signature:
    name: str
    ret_qual: str
    ret: CType
    params_qual: list
    params: list
    # Opt-in extras (empty by default, so the harness does not change):
    records: dict = field(default_factory=dict)  # tag -> Record, structs reached from the signature
    type_decls: str = ""  # the original's type definitions, for the harness
    functions: dict = field(default_factory=dict)  # name -> FuncDecl (callees=True)
    types: Optional[TypeTable] = None
    typedefs: dict = field(default_factory=dict)  # name -> what it stands for (opt-in)

    def parse(self, qual: str) -> CType:
        """A type of this file (e.g. a callee's parameter), with the opt-in
        typedef and struct resolution when it was on."""
        return parse_type(_resolve(qual, self.typedefs), self.types)


def _qual(node) -> str:
    t = node.get("type", {})
    return t.get("desugaredQualType") or t.get("qualType", "")


def read_signature(path: str, func: str, structs: bool = False,
                   callees: bool = False) -> Signature:
    """Read the definition of `func` from a C file with clang's JSON dump.

    Opt-in: `structs` adds struct types reached through pointers (and resolves
    typedefs of scalars, e.g. size_t); `callees` lists the file's other
    functions in `Signature.functions`. Both leave the result unchanged for a
    function they do not concern."""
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
        if "(" not in fn_shown or "(" not in fn_plain:  # declared through a function typedef
            raise Unsupported(f"function type {fn_shown!r}")
        ret_qual = fn_shown[: fn_shown.index("(")].strip()
        ret_plain = fn_plain[: fn_plain.index("(")].strip()
        params = [n for n in inner if n.get("kind") == "ParmVarDecl"]
        if decl.get("variadic"):
            raise Unsupported("variadic function")
        quals = [_qual(p) for p in params]
        shown = [p["type"]["qualType"] for p in params]
        if not (structs or callees):
            ret = parse_type(ret_plain) if ret_plain != "void" else CType("void")
            return Signature(func, ret_qual, ret, shown, [parse_type(q) for q in quals])
        if ret_plain != "void":
            _check_returns(path, decl)
        main = _main_file_decls(tree, path)
        typedefs = _typedefs(tree)
        types = _type_table(tree, typedefs, {d["id"] for d in main}) if structs else None
        if structs:
            quals = [_resolve(p["type"]["qualType"], typedefs) for p in params]
            ret_plain = _resolve(ret_qual, typedefs)
        ret = parse_type(ret_plain, types) if ret_plain != "void" else CType("void")
        sig = Signature(func, ret_qual, ret, shown, [parse_type(q, types) for q in quals])
        sig.types = types
        sig.typedefs = typedefs
        if structs:
            sig.records = _reachable_records(sig, types)
        if callees:
            sig.functions = _functions(main, func, typedefs)
        if sig.records or any(not f.defined for f in sig.functions.values()):
            with open(path, "rb") as f:
                sig.type_decls = _copy_type_decls(main, f.read())
        return sig
    raise Unsupported(f"no definition of {func}")


# ---------- opt-in: structs and callees ----------

def _check_returns(path: str, decl: dict) -> None:
    """Unsupported if the function can reach its end without returning a value.

    Its result is then whatever the return register held: undefined, and not
    caught by the sanitizers in C, so two builds of the same function would
    disagree. Real code does this (AnghaBench gives functions of unknown
    return type `int`, and gcc_unreachable() falls through)."""
    proc = subprocess.run(["clang", "-std=gnu11", "-fsyntax-only", "-Wno-everything", "-Wreturn-type",
                           path],
                          capture_output=True, text=True)
    lines = {int(m.group(1)) for m in re.finditer(
        r":(\d+):\d+: (?:warning|error): non-void function does not return a value", proc.stderr)}
    if not lines:
        return
    end = decl.get("range", {}).get("end", {})
    end = end.get("expansionLoc", end)
    with open(path, "rb") as f:
        end_line = f.read()[: end.get("offset", -1)].count(b"\n") + 1
    if end_line in lines:
        raise Unsupported("non-void function can end without returning a value")

def _main_file_decls(tree: dict, path: str) -> list:
    """Top-level declarations written in `path` itself, not in its headers.

    clang's JSON leaves out a location's "file" when it is the same as the
    previous location printed, so the current file is tracked in order."""
    state = {"file": None}

    def scan(x):
        if isinstance(x, dict):
            if "offset" in x and "file" in x:
                state["file"] = x["file"]
            for v in x.values():
                scan(v)
        elif isinstance(x, list):
            for v in x:
                scan(v)

    out = []
    for decl in tree.get("inner", []):
        scan(decl.get("loc", {}))
        here = state["file"]
        scan({k: v for k, v in decl.items() if k != "loc"})
        if here == path and not decl.get("isImplicit"):
            out.append(decl)
    return out


def _typedefs(tree: dict) -> dict:
    out = {}
    for d in tree.get("inner", []):
        if d.get("kind") == "TypedefDecl" and "name" in d:
            out[d["name"]] = d["type"]["qualType"]
    return out


_WORD_RE = re.compile(r"(?<!struct )(?<!union )(?<!enum )\b[A-Za-z_]\w*\b")


def _resolve(t: str, typedefs: dict) -> str:
    """Replace typedef names with what they stand for (struct tags stay)."""
    for _ in range(8):  # typedefs of typedefs
        new = _WORD_RE.sub(lambda m: typedefs.get(m.group(0), m.group(0)), t)
        if new == t:
            break
        t = new
    return t


def _records(decl: dict):
    """RecordDecls in a declaration, including nested ones (C puts their tags
    at file scope)."""
    if decl.get("kind") == "RecordDecl":
        yield decl
    for d in decl.get("inner", []) or []:
        if d.get("kind") in ("RecordDecl", "TypedefDecl", "FieldDecl", "VarDecl"):
            yield from _records(d)


def _type_table(tree: dict, typedefs: dict, main_ids: set) -> TypeTable:
    types = TypeTable()
    owners = {}  # anonymous record id -> typedef name
    for d in tree.get("inner", []):
        if d.get("kind") == "TypedefDecl":
            for e in d.get("inner", []):
                own = e.get("ownedTagDecl") or {}
                if own.get("kind") == "RecordDecl" and not own.get("name"):
                    owners[own["id"]] = d["name"]
    recs = []
    for d in tree.get("inner", []):
        in_main = d["id"] in main_ids
        for r in _records(d):
            if not r.get("completeDefinition"):
                continue
            kw = r.get("tagUsed", "struct")
            if r.get("name"):
                spell = f"{kw} {r['name']}"
                types.alias[spell] = spell
            elif r["id"] in owners:
                spell = owners[r["id"]]
                types.alias[f"{kw} {spell}"] = spell
                types.alias[spell] = spell
            else:
                continue  # an anonymous member struct: not reachable by name
            recs.append((spell, kw, r, in_main))
    for spell, kw, r, in_main in recs:
        rec = Record(spell)
        types.records[spell] = rec
        if not in_main:  # e.g. FILE: generating its fields makes no sense
            rec.unsupported = f"{spell} is defined in a header"
            continue
        if kw != "struct":
            rec.unsupported = f"{spell} is a union"
            continue
        for f in r.get("inner", []):
            if f.get("kind") != "FieldDecl":
                continue
            if f.get("isBitfield"):
                rec.unsupported = f"{spell} has a bit-field"
                break
            if not f.get("name"):
                rec.unsupported = f"{spell} has an anonymous member"
                break
            try:
                rec.fields.append((f["name"], _parse_field(_resolve(f["type"]["qualType"], typedefs),
                                                           types)))
            except Unsupported as e:
                rec.unsupported = f"{spell}.{f['name']}: {e}"
                break
        if not rec.fields and not rec.unsupported:
            rec.unsupported = f"{spell} has no fields"
    return types


def _reachable_records(sig: Signature, types: TypeTable) -> dict:
    """The structs reached from the signature (through pointers or by value);
    Unsupported for one that cannot be generated or compared."""
    out = {}
    for t in sig.params + [sig.ret]:
        add_records(t, types, out)
    return out


def add_records(t: CType, types: TypeTable, out: dict) -> None:
    """Add the structs reachable from `t` to `out`; Unsupported for one that
    cannot be generated or compared."""
    while t.kind in ("ptr", "array"):
        t = t.pointee
    if t.kind != "struct" or t.tag in out:
        return
    rec = types.records.get(t.tag)
    if rec is None:
        raise Unsupported(f"no definition of {t.tag}")
    if rec.unsupported:
        raise Unsupported(rec.unsupported)
    out[t.tag] = rec
    for _, ft in rec.fields:
        add_records(ft, types, out)


def _functions(main: list, func: str, typedefs: dict) -> dict:
    """The file's other functions: defined here, or only declared."""
    out = {}
    for d in main:
        if d.get("kind") != "FunctionDecl" or d.get("name") in (None, func):
            continue
        inner = d.get("inner", []) or []
        defined = any(n.get("kind") == "CompoundStmt" for n in inner)
        fn = d["type"]["qualType"]
        if "(" not in fn:  # declared through a function typedef: not modelled
            fn = d["type"].get("desugaredQualType", "")
            if "(" not in fn:
                continue
        prev = out.get(d["name"])
        out[d["name"]] = FuncDecl(
            d["name"], defined or bool(prev and prev.defined),
            ret_qual=fn[: fn.index("(")].strip(),
            params_qual=[n["type"]["qualType"] for n in inner if n.get("kind") == "ParmVarDecl"],
            variadic=bool(d.get("variadic")), implicit=bool(d.get("isImplicit")))
    return out


def _off(loc: dict) -> int:
    loc = loc.get("expansionLoc", loc)
    return loc["offset"]


def _copy_type_decls(main: list, src: bytes) -> str:
    """The original's type definitions and macros, as text for the harness:
    every top-level struct, union, enum and typedef of the file, in order
    (overlapping ranges merged, so a typedef of a struct is copied once), and
    its #define lines (a field's size may be a macro)."""
    spans = []
    for d in main:
        if d.get("kind") not in ("RecordDecl", "TypedefDecl", "EnumDecl"):
            continue
        r = d.get("range", {})
        try:
            b = _off(r["begin"])
            e_loc = r["end"].get("expansionLoc", r["end"])
            e = e_loc["offset"] + e_loc.get("tokLen", 0)
        except KeyError:
            continue
        spans.append([b, e])
    spans.sort()
    merged = []
    for b, e in spans:
        if merged and b <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], e)
        else:
            merged.append([b, e])
    text = src.decode("utf-8", "replace")
    # System headers the types may need (e.g. wint_t), and macros, with their
    # continuation lines.
    directives, lines, k = [], text.splitlines(), 0
    while k < len(lines):
        line = lines[k]
        d = line.lstrip()
        if re.match(r"#\s*(define\b|include\s*<)", d):
            block = [line]
            while block[-1].rstrip().endswith("\\") and k + 1 < len(lines):
                k += 1
                block.append(lines[k])
            directives.append("\n".join(block))
        k += 1
    parts = [src[b:e].decode("utf-8", "replace") + ";" for b, e in merged]
    return "\n".join(directives + parts) + "\n"


def read_signature_decl(text: str, func: str, prelude: str = None, structs: bool = False,
                        callees: bool = False) -> Signature:
    """A signature given as a C declaration, e.g. "int func0(const char *s)".

    In binary mode the signature does not come from the original's source
    (in real use it is e.g. Ghidra's guess). Typedefs are resolved, so the
    harness can spell the types without the header that defined them;
    `prelude` is a header to parse the declaration with (e.g. Ghidra's types).

    Opt-in, as for read_signature: with `structs`, the text may define the
    structs the function takes (from debug information, or the decompiler's
    recovered types); with `callees`, it may declare the functions the binary
    calls but does not define, which then get models instead of stubs that
    abort.
    """
    import os
    import tempfile

    head = f'#include "{prelude}"\n' if prelude else ""
    std = "#include <stddef.h>\n#include <stdint.h>\n#include <stdbool.h>\n"
    if (structs or callees) and re.search(
            r"\btypedef\b[^;{}]*\b(bool|size_t|u?int\d+_t|u?intptr_t|ptrdiff_t)\s*;", text):
        std = ""  # the text defines standard names itself (AnghaBench does)
    head += std
    with tempfile.TemporaryDirectory(prefix="vdec-sig-") as d:
        path = os.path.join(d, "sig.c")
        with open(path, "w") as f:
            f.write(head + text.strip().rstrip(";") + ";\n")
        proc = subprocess.run(
            ["clang", "-std=gnu11", "-w", "-fsyntax-only", "-Xclang", "-ast-dump=json", path],
            capture_output=True, text=True)
        with open(path, "rb") as f:
            sig_bytes = f.read()
    if proc.returncode != 0:
        raise Unsupported("signature does not parse: " + proc.stderr.strip()[:300])
    tree = json.loads(proc.stdout)
    if structs or callees:
        return _decl_signature_opt_in(tree, path, sig_bytes, func, structs, callees, prelude)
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


def _decl_signature_opt_in(tree, path, sig_bytes, func, structs, callees, prelude=None) -> Signature:
    """read_signature_decl with the opt-in struct and callee support."""
    main = _main_file_decls(tree, path)
    typedefs = _typedefs(tree)
    types = _type_table(tree, typedefs, {d["id"] for d in main}) if structs else None
    for decl in reversed(tree.get("inner", [])):
        if decl.get("kind") != "FunctionDecl" or (decl.get("name") != func
                                                  and not func.startswith("0x")):
            continue
        if decl.get("variadic"):
            raise Unsupported("variadic function")
        fn = decl["type"]["qualType"]
        if "(" not in fn:
            raise Unsupported(f"function type {fn!r}")
        ret_text = _resolve(fn[: fn.index("(")].strip(), typedefs)
        params = [n for n in decl.get("inner", []) if n.get("kind") == "ParmVarDecl"]
        quals = [_resolve(p["type"]["qualType"], typedefs) for p in params]
        ret = parse_type(ret_text, types) if ret_text != "void" else CType("void")
        sig = Signature(decl["name"], ret_text, ret, quals, [parse_type(q, types) for q in quals])
        sig.types, sig.typedefs = types, typedefs
        if structs:
            sig.records = _reachable_records(sig, types)
        if callees:
            sig.functions = _functions(main, decl["name"], typedefs)
        if sig.records or any(not f.defined for f in sig.functions.values()):
            sig.type_decls = _copy_type_decls(main, sig_bytes)
            # The harness has the definitions now, so it spells the types as
            # written (a typedef of an anonymous struct has no other spelling).
            sig.ret_qual = fn[: fn.index("(")].strip()
            sig.params_qual = [p["type"]["qualType"] for p in params]
            if prelude:  # the types may use the prelude's (e.g. Ghidra's undefined4)
                sig.type_decls = f'#include "{os.path.abspath(prelude)}"\n' + sig.type_decls
        return sig
    raise Unsupported(f"no declaration of {func} in the signature")
