"""Generate the C test harness for one function signature."""

import re

from .ctypes_model import CType, Signature


def _collect(t: CType, out: dict) -> None:
    if t.key in out:
        return
    out[t.key] = t
    if t.kind == "ptr":
        _collect(t.pointee, out)


def _gen_expr(t: CType) -> str:
    if t.kind == "int":
        return f"({t.c_name()})vd_gen_int({t.bits}, {int(t.signed)})"
    if t.kind == "char":
        return "vd_gen_char()"
    if t.kind == "bool":
        return "vd_gen_bool()"
    if t.kind == "float":
        return f"({t.c_name()})vd_gen_float()"
    if t.is_string:
        return f"vd_gen_string({int(t.const_pointee)})"
    return f"vd_gen_{t.key}()"


def _elem_body(t: CType) -> str:
    """Body of a function that emits the value stored at `p`."""
    if t.kind == "int":
        emit = "vd_emit_i((long long)" if t.signed else "vd_emit_u((unsigned long long)"
        return f"{emit}*(const {t.c_name()} *)p);"
    if t.kind == "char":
        return "vd_emit_i((long long)*(const char *)p);"
    if t.kind == "bool":
        return "vd_emit_i(*(const unsigned char *)p != 0);"
    if t.kind == "float":
        return f"vd_emit_f((double)*(const {t.c_name()} *)p);"
    if t.kind == "ptr":
        pt = t.pointee
        return (
            f"vd_ptr(*(void *const *)p, sizeof({pt.c_name()}), vd_el_{pt.key}, "
            f"{int(pt.kind == 'char')});"
        )
    raise ValueError(t)


def _c_str(s: str) -> str:
    out = []
    for ch in s.encode("utf-8", "replace"):
        if ch in (34, 92):
            out.append("\\" + chr(ch))
        elif 32 <= ch < 127:
            out.append(chr(ch))
        else:
            out.append(f"\\x{ch:02x}\"\"")
    return '"' + "".join(out) + '"'


def extract_dictionary(src: str, func: str) -> dict:
    """Constants of the original function: they are also visible in its binary,
    so using them needs no tests or source."""
    start = src.find(func)
    body = src[start:] if start >= 0 else src
    strings = [bytes(m, "utf-8").decode("unicode_escape", "replace")
               for m in re.findall(r'"((?:[^"\\\n]|\\.)*)"', body)]
    chars = set()
    for m in re.findall(r"'((?:[^'\\\n]|\\.))'", body):
        c = bytes(m, "utf-8").decode("unicode_escape", "replace")
        if c and 32 <= ord(c[0]) < 127:
            chars.add(c[0])
    for s in strings:
        chars.update(c for c in s if 32 <= ord(c) < 127)
    ints = set()
    for m in re.findall(r"(?<![\w.])(\d+)(?![\w.])", body):
        v = int(m)
        if v < 2**31:
            ints.add(v)
    lits = "".join(sorted(chars))
    return {
        "strings": [s for s in strings if s][:64],
        "ints": sorted(ints)[:64],
        # Two alphabets, because a mix of both tends to break parsers that
        # expect only one kind (e.g. "12/5" or lowercase words).
        "alpha_digits": lits + "0123456789" if lits else "",
        "alpha_lower": lits + "abcdefghijklmnopqrstuvwxyz" if lits else "",
        "lits": lits,
    }


# Library functions that turn strings into numbers. An original that calls
# one of them gets well-formed numeric strings among its inputs (see
# vd_gen_numeric in vdec_rt.h). The glibc names cover what compilers emit for
# them in objects (e.g. __isoc99_sscanf, __isoc23_strtol, __strtol_internal).
NUMBER_PARSERS = ("atof", "atoi", "atol", "atoll", "strtod", "strtof", "strtold", "strtol",
                  "strtoll", "strtoul", "strtoull", "strtoimax", "strtoumax", "sscanf")
_PARSER_RE = re.compile(r"\b(?:" + "|".join(NUMBER_PARSERS) + r")\s*\(")


def calls_number_parser(src: str) -> bool:
    """Whether C source calls a string-to-number function."""
    return bool(_PARSER_RE.search(src or ""))


def symbol_is_number_parser(name: str) -> bool:
    """Whether an undefined symbol of an object is a string-to-number function."""
    base = re.sub(r"^__(?:isoc\d+_)?", "", name)
    base = re.sub(r"(?:_internal|_l)$", "", base)
    return base in NUMBER_PARSERS


def generate(sig: Signature, dictionary: dict = None, numeric: bool = False,
             loader: bool = False, dispatch: bool = False) -> str:
    """The harness for `sig`. `numeric` adds numeric strings to string inputs
    (opt-in: it changes the inputs of every function with a string argument).
    `loader` calls the function through a pointer that the binary loader
    (vdec_loader.h) sets, for originals given as executables. `dispatch`
    also links a candidate as `vd_cand` and calls it instead of the original
    when VDEC_CAND is set: binary mode's UB probe runs both in one executable,
    so that reads past an object see the same bytes."""
    types: dict = {}
    for t in sig.params + [sig.ret]:
        if t.kind != "void":
            _collect(t, types)

    lines = ["#define VD_NUMERIC_STRINGS"] if numeric else []
    d = dictionary or {}
    if d.get("strings") or d.get("ints") or d.get("alpha_digits"):
        ss = d.get("strings") or [""]
        ii = d.get("ints") or [0]
        lines += [
            "#define VD_HAVE_DICT",
            f"static const char *const vd_dict_s[] = {{{', '.join(_c_str(s) for s in ss)}}};",
            f"static const int vd_dict_ns = {len(d.get('strings') or [])};",
            f"static const long long vd_dict_i[] = {{{', '.join(str(v) + 'LL' for v in ii)}}};",
            f"static const int vd_dict_ni = {len(d.get('ints') or [])};",
            f"static const char vd_dict_alpha_digits[] = {_c_str(d.get('alpha_digits', ''))};",
            f"static const char vd_dict_alpha_lower[] = {_c_str(d.get('alpha_lower', ''))};",
            f"static const char vd_dict_lits[] = {_c_str(d.get('lits', ''))};",
        ]
    if loader:
        lines.append("#define VD_LOADER")
    if dispatch:
        lines.append("#define VD_DISPATCH")
    lines += ['#include "vdec_rt.h"', ""]
    # The return type is read as unsigned char for bool, so a candidate that
    # returns any non-zero byte still counts as true.
    ret_decl = "unsigned char" if sig.ret.kind == "bool" else sig.ret_qual
    params = ", ".join(sig.params_qual) if sig.params_qual else "void"
    if loader or dispatch:
        fn_t = f"{ret_decl} (*)({params})"
        lines.append(f"static {ret_decl} (*vd_target)({params});")
        if dispatch:
            lines.append(f"{ret_decl} vd_cand({params});")
            lines.append(f'static void vd_set_target(void *p) {{ vd_target = getenv("VDEC_CAND") '
                         f'? vd_cand : ({fn_t})p; }}')
        else:
            lines.append("static void vd_set_target(void *p) { vd_target = p; }")
        if dispatch and not loader:
            lines.append(f"{ret_decl} {sig.name}({params});")
            lines.append(f"static void *vd_orig_func(void) {{ return (void *){sig.name}; }}")
        call = "vd_target"
    else:
        lines.append(f"{ret_decl} {sig.name}({params});")
        call = sig.name
    lines.append("")

    # Element emitters, declared first because pointer emitters refer to them.
    for key in types:
        lines.append(f"static void vd_el_{key}(const void *p);")
    for key, t in types.items():
        lines.append(f"static void vd_el_{key}(const void *p) {{ {_elem_body(t)} }}")
    lines.append("")

    # Generators for non-string pointers (arrays of vd_L elements).
    ptrs = [t for t in types.values() if t.kind == "ptr" and not t.is_string]
    for t in ptrs:
        lines.append(f"static {t.c_name()} vd_gen_{t.key}(void);")
    for t in ptrs:
        el = t.pointee
        # Writable arrays of scalars are often output buffers of a fixed size
        # (e.g. 26 letter counts), so give them zeroed extra room.
        extra = 64 if (not t.const_pointee and el.kind != "ptr") else 0
        lines += [
            f"static {t.c_name()} vd_gen_{t.key}(void) {{",
            "  int n = vd_L;",
            f"  {t.c_name()} a = vd_alloc(sizeof({el.c_name()}) * (size_t)(n + {extra}));",
            f"  for (int k = 0; k < n; k++) a[k] = {_gen_expr(el)};",
            "  return a;",
            "}",
        ]
    lines.append("")

    body = ["static void vd_run_one(int dump_input) {"]
    for i, t in enumerate(sig.params):
        body.append(f"  {t.c_name()} a{i} = {_gen_expr(t)};")
    body.append("  vd_inputs_ready();")
    body.append("  if (dump_input) {")
    body.append('    vd_emit(" IN");')
    for i, t in enumerate(sig.params):
        body.append(f'    vd_emit(" a{i}"); vd_el_{t.key}(&a{i});')
    body.append("    vd_nvis = 0; vd_nnew = 0;")
    body.append("  }")
    args = ", ".join(f"({q})a{i}" for i, q in enumerate(sig.params_qual))
    if sig.ret.kind == "void":
        body.append(f"  {call}({args});")
        body.append("  vd_returned();")
        body.append('  vd_emit(" RET void");')
    else:
        body.append(f"  {ret_decl} r = {call}({args});")
        body.append("  vd_returned();")
        body.append('  vd_emit(" RET");')
        if sig.ret.kind == "bool":
            body.append("  vd_emit_i(r != 0);")
        else:
            body.append(f"  {{ {sig.ret.c_name()} rv = ({sig.ret.c_name()})r; vd_el_{sig.ret.key}(&rv); }}")
    for i, t in enumerate(sig.params):
        if t.kind == "ptr":
            body.append(f'  vd_emit(" ARG{i}"); vd_el_{t.key}(&a{i});')
    body.append("}")
    return "\n".join(lines + body) + "\n"
