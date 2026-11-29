"""Binary mode: the original is compiled code, not source.

The original is given as an x86-64 ELF file plus the function's name and
signature:

- a relocatable object (`.o`): it is relinked into the harness. Its other
  global symbols are made local, so they cannot clash with the harness.
  Undefined symbols that the C library does not provide get stubs: a function
  stub aborts (the input becomes invalid, never a pass), a data stub is a
  zeroed buffer. Both are listed in the result.
- an executable or shared object (ET_EXEC / ET_DYN): the harness maps it with
  a small loader (runtime/vdec_loader.h) and calls the function at its
  symbol's address (or an address given as `0x...`, for stripped binaries).

The harness dictionary is read from the binary (strings in read-only data,
immediates in the code), since there is no source to read it from.
"""

import hashlib
import os
import re
import shutil
import struct
import subprocess

RUNTIME = os.path.join(os.path.dirname(__file__), "runtime")

ET_REL, ET_EXEC, ET_DYN = 1, 2, 3


class BinaryError(Exception):
    pass


def elf_kind(path: str) -> str:
    """'object', 'executable' (ET_EXEC or ET_DYN); raises BinaryError otherwise."""
    with open(path, "rb") as f:
        head = f.read(20)
    if len(head) < 20 or head[:4] != b"\x7fELF":
        raise BinaryError("not an ELF file")
    if head[4] != 2 or head[5] != 1:
        raise BinaryError("only 64-bit little-endian ELF is supported")
    e_type, e_machine = struct.unpack_from("<HH", head, 16)
    if e_machine != 62:
        raise BinaryError(f"only x86-64 is supported (e_machine {e_machine})")
    if e_type == ET_REL:
        return "object"
    if e_type in (ET_EXEC, ET_DYN):
        return "executable"
    raise BinaryError(f"unsupported ELF type {e_type}")


def file_digest(path: str) -> str:
    with open(path, "rb") as f:
        return hashlib.sha256(f.read()).hexdigest()


# ---------- reading ELF sections (enough for the dictionary) ----------

def _sections(data: bytes):
    """[(name, type, flags, addr, offset, size)] of a 64-bit ELF."""
    e_shoff, = struct.unpack_from("<Q", data, 0x28)
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 0x3A)
    if not e_shoff or not e_shnum:
        return []
    raw = []
    for k in range(e_shnum):
        off = e_shoff + k * e_shentsize
        name, typ, flags, addr, offset, size = struct.unpack_from("<IIQQQQ", data, off)
        raw.append((name, typ, flags, addr, offset, size))
    stroff = raw[e_shstrndx][4] if e_shstrndx < len(raw) else 0

    def nm(i):
        end = data.find(b"\0", stroff + i)
        return data[stroff + i:end].decode("latin-1")

    return [(nm(n), t, fl, a, o, s) for n, t, fl, a, o, s in raw]


_PRINTABLE = set(range(32, 127)) | {9, 10}


def rodata_strings(path: str, limit: int = 64) -> list:
    """NUL-terminated printable strings in the read-only data sections, in
    file order. Mergeable string sections (.rodata.str*) keep strings of any
    length; other read-only data needs 3 or more characters, so constants and
    jump tables are not read as text."""
    with open(path, "rb") as f:
        data = f.read()
    out, seen = [], set()
    for name, typ, _flags, _addr, off, size in _sections(data):
        if typ == 8 or not name.startswith(".rodata"):  # 8 = SHT_NOBITS
            continue
        min_len = 1 if name.startswith(".rodata.str") else 3
        for chunk in data[off:off + size].split(b"\0"):
            if len(chunk) >= min_len and all(b in _PRINTABLE for b in chunk):
                s = chunk.decode("latin-1")
                if s not in seen:
                    seen.add(s)
                    out.append(s)
    return out[:limit]


_IMM = re.compile(r"\$(-?0x[0-9a-f]+)")


def code_immediates(path: str, func: str = None):
    """(ints, chars): non-negative immediates of the code, and the printable
    ones used in comparisons or subtractions (character tests such as
    `c == 'a'` or `c - '0'`). For an executable only `func` is read."""
    cmd = ["llvm-objdump", "-d", "--no-show-raw-insn", "--no-leading-addr", path]
    if func and elf_kind(path) == "executable" and not func.startswith("0x"):
        cmd.insert(2, f"--disassemble-symbols={func}")
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    ints, chars = set(), set()
    for line in p.stdout.splitlines():
        line = line.strip()
        if not line or "%rsp" in line and line.split()[0] in ("sub", "add", "and"):
            continue
        for m in _IMM.findall(line):
            v = int(m, 16)
            if 0 <= v < 2 ** 31:
                ints.add(v)
                op = line.split()[0]
                if 32 <= v < 127 and (op.startswith("cmp") or op.startswith("sub")
                                      or op.startswith("add") or op.startswith("lea")):
                    chars.add(chr(v))
    return sorted(ints), chars


def extract_dictionary_binary(path: str, func: str) -> dict:
    """The harness dictionary (as harness.extract_dictionary) from a binary."""
    strings = rodata_strings(path)
    ints, chars = code_immediates(path, func)
    for s in strings:
        chars.update(c for c in s if 32 <= ord(c) < 127)
    lits = "".join(sorted(chars))
    return {
        "strings": [s for s in strings if s][:64],
        "ints": ints[:64],
        "alpha_digits": lits + "0123456789" if lits else "",
        "alpha_lower": lits + "abcdefghijklmnopqrstuvwxyz" if lits else "",
        "lits": lits,
    }


# ---------- symbols ----------

def _nm(path: str, *flags) -> list:
    p = subprocess.run(["llvm-nm", *flags, path], capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise BinaryError("llvm-nm failed: " + p.stderr.strip()[:300])
    return [line.split() for line in p.stdout.splitlines() if line.strip()]


def undefined_symbols(path: str) -> list:
    """Undefined symbols of an object, or dynamic imports of an executable."""
    kind = elf_kind(path)
    rows = _nm(path, "-u") if kind == "object" else _nm(path, "-D", "-u")
    return sorted({r[-1].split("@")[0] for r in rows})


def defines(path: str, func: str) -> bool:
    if func.startswith("0x"):
        return True
    for flags in (("--defined-only",), ("-D", "--defined-only")):
        try:
            rows = _nm(path, *flags)
        except BinaryError:
            continue
        if any(len(r) >= 3 and r[-1] == func and r[-2] in "TtWw" for r in rows):
            return True
    return False


def _function_symbols(path: str) -> set:
    """Undefined symbols that the object calls (PLT32 relocations)."""
    p = subprocess.run(["llvm-readelf", "-r", path], capture_output=True, text=True, timeout=60)
    out = set()
    for line in p.stdout.splitlines():
        parts = line.split()
        if len(parts) >= 5 and parts[2] == "R_X86_64_PLT32":
            out.add(parts[4].split("@")[0])
    return out


_UNDEF_RE = re.compile(r"undefined (?:reference to|symbol:?) [`']?([A-Za-z_.$][\w.$]*)")


def prepare_object(work: str, path: str, func: str, out_name: str = "orig_bin.o") -> str:
    """A copy of the object with only `func` left global."""
    if not defines(path, func):
        raise BinaryError(f"the object does not define {func}")
    out = os.path.join(work, out_name)
    p = subprocess.run(["llvm-objcopy", f"--globalize-symbol={func}",
                        f"--keep-global-symbol={func}", path, out],
                       capture_output=True, text=True, timeout=60)
    if p.returncode != 0:
        raise BinaryError("llvm-objcopy failed: " + p.stderr.strip()[:300])
    return out


def link_object(work: str, name: str, harness_c: str, obj, base_flags: list, extra: list):
    """Link the harness with the object (or a list of objects), adding stubs
    for undefined symbols the C library does not have. Returns (exe or None,
    error text, stubs)."""
    exe = os.path.join(work, name)
    objs = [obj] if isinstance(obj, str) else list(obj)
    link = ["clang", *base_flags, *extra, "-I", RUNTIME, harness_c, *objs, "-lm", "-o", exe]
    p = subprocess.run(link, capture_output=True, text=True, timeout=120)
    if p.returncode == 0:
        return exe, "", []
    missing = sorted(set(_UNDEF_RE.findall(p.stderr)) - {"main"})
    if not missing:
        return None, p.stderr, []
    calls = set().union(*(_function_symbols(o) for o in objs))
    lines = ["#include <stdio.h>", "#include <stdlib.h>", "#include <unistd.h>"]
    stubs = []
    for sym in missing:
        if sym in calls:
            # Unknown behaviour: the input on which it is reached is invalid.
            lines.append(f'long {sym}(void) {{ write(2, "vdec stub {sym}\\n", '
                         f'{len("vdec stub ") + len(sym) + 1}); abort(); }}')
            stubs.append({"symbol": sym, "kind": "function"})
        else:
            lines.append(f"char {sym}[65536] __attribute__((aligned(64)));")
            stubs.append({"symbol": sym, "kind": "data"})
    stub_c = os.path.join(work, name + "_stubs.c")
    with open(stub_c, "w") as f:
        f.write("\n".join(lines) + "\n")
    stub_o = os.path.join(work, name + "_stubs.o")
    p2 = subprocess.run(["clang", "-w", "-O0", "-c", stub_c, "-o", stub_o],
                        capture_output=True, text=True, timeout=60)
    if p2.returncode != 0:
        return None, p.stderr + p2.stderr, stubs
    p3 = subprocess.run(link[:-2] + [stub_o, "-o", exe], capture_output=True, text=True, timeout=120)
    if p3.returncode != 0:
        return None, p3.stderr, stubs
    return exe, "", stubs


def copy_executable(work: str, path: str) -> str:
    out = os.path.join(work, "orig_bin.elf")
    shutil.copy(path, out)
    return out
