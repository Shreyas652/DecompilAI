"""Generate the C test harness for one function signature."""

import re

from .ctypes_model import CType, Signature, Unsupported, add_records


def _collect(t: CType, out: dict, records: dict = None) -> None:
    if t.key in out:
        return
    out[t.key] = t
    if t.kind in ("ptr", "array"):
        _collect(t.pointee, out, records)
    elif t.kind == "struct":
        for _, ft in records[t.tag].fields:
            _collect(ft, out, records)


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


def _elem_body(t: CType, records: dict = None) -> str:
    """Body of a function that emits the value stored at `p`."""
    if t.kind == "struct":
        parts = [f"const {t.tag} *s = p;", 'vd_emit(" {");']
        for name, ft in records[t.tag].fields:
            parts.append(f"vd_el_{ft.key}(&s->{name});")
        parts.append('vd_emit(" }");')
        return " ".join(parts)
    if t.kind == "array":
        el = t.pointee
        return (f"for (int k = 0; k < {t.count}; k++) "
                f"vd_el_{el.key}((const char *)p + (size_t)k * sizeof({el.c_name()}));")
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


# Type names the harness's own headers define.
STD_TYPEDEFS = set("""size_t ssize_t ptrdiff_t intptr_t uintptr_t intmax_t uintmax_t wchar_t wint_t
int8_t int16_t int32_t int64_t uint8_t uint16_t uint32_t uint64_t
int_least8_t int_least16_t int_least32_t int_least64_t uint_least8_t uint_least16_t
uint_least32_t uint_least64_t int_fast8_t int_fast16_t int_fast32_t int_fast64_t
uint_fast8_t uint_fast16_t uint_fast32_t uint_fast64_t off_t pid_t FILE va_list""".split())
# Struct tags they define (an original may define its own `struct timeval`).
STD_TAGS = set("""timeval timespec tm stat sigaction sigevent rusage itimerval itimerspec pollfd
timezone tms dirent sched_param iovec sockaddr winsize lconv option rlimit utsname passwd group
termios flock div_t""".split())


def _set(lhs: str, t: CType, rhs: str) -> str:
    """Assign through a cast, so const fields can be filled too."""
    return f"*({t.c_name()} *)(void *)&{lhs} = {rhs};"


def _fill_value(lhs: str, t: CType) -> list:
    """Statements that fill the object `lhs` of type `t` inside a struct."""
    if t.kind == "struct":
        return [f"vd_fill_{t.key}(&{lhs});"]
    if t.kind == "array":
        el = t.pointee
        if el.kind == "char":  # a char array is a string more often than not
            return [f"{{ const char *t = vd_gen_string(1); size_t n = strlen(t);",
                    f"  if (n > {t.count - 1}) n = {t.count - 1};",
                    f"  memcpy((char *)(void *){lhs}, t, n); ((char *)(void *){lhs})[n] = 0; }}"]
        inner = _fill_value(f"(({el.c_name()} *)(void *){lhs})[k]", el)
        return [f"for (int k = 0; k < {t.count}; k++) {{ {' '.join(inner)} }}"]
    if t.kind == "ptr" and t.pointee.kind == "struct":
        return [_set(lhs, t, f"vd_node_{t.pointee.key}()")]
    return [_set(lhs, t, _gen_expr(t))]


def _struct_generators(types: dict, records: dict):
    """C code that builds struct inputs: declarations, definitions, and the
    tags that have an ordered fill."""
    structs = [t for t in types.values() if t.kind == "struct"]
    sptrs = [t for t in types.values() if t.kind == "ptr" and t.pointee.kind == "struct"]
    decls = []
    for t in structs:
        k, T = t.key, t.tag
        decls += [f"static void vd_fill_{k}({T} *s);", f"static {T} *vd_node_{k}(void);",
                  f"static {T} *vd_pool_{k}[VD_MAXNODES];", f"static int vd_npool_{k};"]
    for t in sptrs:
        decls.append(f"static {t.c_name()} vd_gen_{t.key}(void);")
    out = ["static void vd_pools_reset(void) { "
           + " ".join(f"vd_npool_{t.key} = 0;" for t in structs) + " }"]
    ordered = []
    for t in structs:
        k, T = t.key, t.tag
        fields = records[T].fields
        out.append(f"static void vd_fill_{k}({T} *s) {{")
        for name, ft in fields:
            out += ["  " + x for x in _fill_value(f"s->{name}", ft)]
        out.append("}")
        out += [f"static {T} *vd_node_{k}(void) {{",
                f"  if (vd_share && vd_npool_{k} && vd_gen_choice(8) == 0)",
                f"    return vd_pool_{k}[vd_gen_choice(vd_npool_{k})];",
                "  if (!vd_node_new()) return NULL;",
                "  vd_nodes_left--;",
                f"  {T} *s = vd_alloc(sizeof({T}));",
                f"  if (vd_npool_{k} < VD_MAXNODES) vd_pool_{k}[vd_npool_{k}++] = s;",
                f"  vd_fill_{k}(s);",
                "  return s;",
                "}"]
        # Ordered fill: the first numeric field is the key.
        key = next(((n, ft) for n, ft in fields if ft.kind in ("int", "char", "float")), None)
        if key:
            kn, kt = key
            kids = [n for n, ft in fields
                    if ft.kind == "ptr" and ft.pointee.kind == "struct" and ft.pointee.tag == T]
            walk = [f"static void vd_walk_{k}({T} *s) {{", "  if (!s || vd_ord_seen(s)) return;"]
            if len(kids) >= 2:
                walk.append(f"  vd_walk_{k}(s->{kids[0]});")
                walk.append(f"  vd_ord_push(&s->{kn});")
                walk += [f"  vd_walk_{k}(s->{c});" for c in kids[1:]]
            else:
                walk.append(f"  vd_ord_push(&s->{kn});")
                walk += [f"  vd_walk_{k}(s->{c});" for c in kids]
            walk.append("}")
            num = "double" if kt.kind == "float" else "long long"
            cmp = "vd_cmp_d" if kt.kind == "float" else "vd_cmp_ll"
            out += walk + [
                f"static void vd_ord_sort_{k}(void) {{",
                f"  static {num} v[VD_ORDMAX];",
                f"  for (int i = 0; i < vd_ord_n; i++) v[i] = ({num})*({kt.c_name()} *)vd_ord_key[i];",
                f"  qsort(v, (size_t)vd_ord_n, sizeof *v, {cmp});",
                f"  for (int i = 0; i < vd_ord_n; i++) *({kt.c_name()} *)vd_ord_key[i] = ({kt.c_name()})v[i];",
                "}"]
            ordered.append(T)
    for t in sptrs:
        k, T = t.pointee.key, t.pointee.tag
        out += [f"static {t.c_name()} vd_gen_{t.key}(void) {{",
                "  if (vd_gen_choice(16) == 0) return NULL;",
                "  int m = vd_gen_choice(2) ? 1 : (vd_L > 0 ? vd_L : 1);",
                f"  {T} *a = vd_alloc(sizeof({T}) * (size_t)m);",
                f"  for (int k = 0; k < m; k++) if (vd_npool_{k} < VD_MAXNODES) vd_pool_{k}[vd_npool_{k}++] = &a[k];",
                f"  for (int k = 0; k < m; k++) vd_fill_{k}(&a[k]);",
                "  return a;",
                "}"]
    out.append("")
    return decls, out, ordered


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
             loader: bool = False, dispatch: bool = False, models: list = None) -> str:
    """The harness for `sig`. `numeric` adds numeric strings to string inputs
    (opt-in: it changes the inputs of every function with a string argument).
    `loader` calls the function through a pointer that the binary loader
    (vdec_loader.h) sets, for originals given as executables. `dispatch`
    also links a candidate as `vd_cand` and calls it instead of the original
    when VDEC_CAND is set: binary mode's UB probe runs both in one executable,
    so that reads past an object see the same bytes.
    `models` (opt-in callees): FuncDecls of functions the original declares
    but nobody defines; the harness defines them as recorded, uninterpreted
    functions (see vd_calls_begin in vdec_rt.h)."""
    records = sig.records or {}
    types: dict = {}
    for t in sig.params + [sig.ret]:
        if t.kind != "void":
            _collect(t, types, records)
    stubs = []
    if models:
        records = dict(records)
        stubs = [_model_types(fd, sig, records) for fd in models]
        for _, rt, pts in stubs:
            for t in [rt] + pts:
                if t is not None and t.kind != "void":
                    _collect(t, types, records)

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
    if sig.type_decls:  # opt-in structs or callee models: the original's types
        # stdbool's macros would break an original's own `typedef int bool;`
        # (common in AnghaBench); the generated code spells _Bool.
        lines.append("/* The original's type definitions. */")
        if re.search(r"\btypedef\b[^;{}]*\bbool\s*;", sig.type_decls):
            lines += ["#undef bool", "#undef true", "#undef false"]
        # An original may define standard names itself, differently (AnghaBench
        # has `typedef int uint8_t;`): rename them, so its structs keep its layout.
        clash = set(re.findall(r"\btypedef\b[^;{}]*?\b(\w+)\s*;", sig.type_decls)) & STD_TYPEDEFS
        clash |= set(re.findall(r"\b(?:struct|union)\s+(\w+)\s*\{", sig.type_decls)) & STD_TAGS
        for name in sorted(clash):
            lines.append(f"#define {name} vd_orig_{name}")
        lines.append(sig.type_decls)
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
        lines.append(f"static void vd_el_{key}(const void *p) {{ {_elem_body(t, records)} }}")
    lines.append("")

    # Generators for non-string pointers (arrays of vd_L elements).
    ptrs = [t for t in types.values() if t.kind == "ptr" and not t.is_string
            and t.pointee.kind != "struct"]
    ordered = []
    if records:
        struct_decls, struct_defs, ordered = _struct_generators(types, records)
        lines += struct_decls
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
    if records:
        lines += struct_defs

    body = ["static void vd_run_one(int dump_input) {"]
    if records:
        body.append("  vd_struct_begin(); vd_pools_reset();")
    for i, t in enumerate(sig.params):
        if t.kind == "struct":  # opt-in: a struct passed by value
            body.append(f"  {t.tag} a{i}; memset(&a{i}, 0, sizeof a{i}); vd_fill_{t.key}(&a{i});")
        else:
            body.append(f"  {t.c_name()} a{i} = {_gen_expr(t)};")
    for i, t in enumerate(sig.params):
        if t.kind == "ptr" and t.pointee.kind == "struct" and t.pointee.tag in ordered:
            k = t.pointee.key
            body += [f"  if (vd_gen_choice(2)) {{",
                     "    vd_ord_reset();",
                     f"    size_t m = a{i} ? __sanitizer_get_allocated_size(a{i}) / sizeof({t.pointee.tag}) : 0;",
                     f"    for (size_t k = 0; k < m; k++) vd_walk_{k}(&a{i}[k]);",
                     f"    vd_ord_sort_{k}();",
                     "  }"]
    if stubs:
        body.append("  vd_calls_begin();")
    body.append("  vd_inputs_ready();")
    body.append("  if (dump_input) {")
    body.append('    vd_emit(" IN");')
    for i, t in enumerate(sig.params):
        body.append(f'    vd_emit(" a{i}"); vd_el_{t.key}(&a{i});')
    body.append("    vd_nvis = 0; vd_nnew = 0;")
    body.append("  }")
    args = ", ".join(f"a{i}" if t.kind == "struct" else f"({q})a{i}"
                     for i, (q, t) in enumerate(zip(sig.params_qual, sig.params)))
    if records or stubs:  # opt-in: a binary original's unset locals read zero
        body.append("  vd_scrub_stack();")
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
        elif sig.ret.kind == "struct":
            body.append(f"  vd_el_{sig.ret.key}(&r);")
        else:
            body.append(f"  {{ {sig.ret.c_name()} rv = ({sig.ret.c_name()})r; vd_el_{sig.ret.key}(&rv); }}")
    for i, t in enumerate(sig.params):
        if t.kind == "ptr":
            body.append(f'  vd_emit(" ARG{i}"); vd_el_{t.key}(&a{i});')
    body.append("}")
    for fd, rt, pts in stubs:
        body += _model_code(fd, rt, pts)
    return "\n".join(lines + body) + "\n"


def _model_types(fd, sig: Signature, records: dict):
    """(fd, return type, parameter types) of a modelled callee. A parameter
    type the model cannot record is None (it is passed on, not recorded)."""
    if fd.variadic:
        raise Unsupported(f"callee {fd.name} is variadic")
    rt = None
    if fd.ret_qual != "void":
        rt = sig.parse(fd.ret_qual)
        if rt.kind in ("struct", "array"):
            raise Unsupported(f"callee {fd.name} returns a struct by value")
        if sig.types is not None:
            add_records(rt, sig.types, records)
    pts = []
    for q in fd.params_qual:
        try:
            t = sig.parse(q)
            if t.kind in ("struct", "array"):
                t = None
            elif sig.types is not None:
                add_records(t, sig.types, records)
        except Unsupported:
            t = None
        pts.append(t)
    return fd, rt, pts


def _model_code(fd, rt, pts) -> list:
    """A modelled callee: records the call and returns a value that depends
    only on the input, the callee and the arguments."""
    params = ", ".join(f"__typeof__({q}) p{i}" for i, q in enumerate(fd.params_qual)) or "void"
    ret = f"__typeof__({fd.ret_qual})" if fd.ret_qual != "void" else "void"
    out = ["", f"__attribute__((weak)) {ret} {fd.name}({params}) {{",
           f'  uint64_t h = vd_hash(vd_call_seed, "{fd.name}", {len(fd.name)});',
           f'  vd_emit(" CALL {fd.name}");']
    for i, t in enumerate(pts):
        if t is None:
            out.append('  vd_emit(" ?");')
        elif t.kind == "ptr":
            out.append(f"  h = vd_ptr_id(h, (const void *)p{i}, {int(t.is_string)});")
        else:
            out.append(f"  {{ {t.c_name()} v = ({t.c_name()})p{i}; vd_el_{t.key}(&v); "
                       f"h = vd_hash(h, &v, sizeof v); }}")
    # Out-parameters: a writable pointer to a number gets a value written
    # through it, as a callee that returns results that way would. Not chars:
    # a `char *` argument is often a string literal, in read-only memory.
    outs = [(i, t) for i, t in enumerate(pts) if t is not None and t.kind == "ptr"
            and not t.const_pointee and (t.pointee.kind == "float"
                                         or (t.pointee.kind == "int" and t.pointee.bits > 8))]
    if outs:
        out.append("  vd_stub_mode = 1; vd_stub_state = h ^ 0x9e3779b97f4a7c15ULL;")
        out += [f"  if (p{i}) *({t.pointee.c_name()} *)p{i} = {_gen_expr(t.pointee)};"
                for i, t in outs]
        out.append("  vd_stub_mode = 0;")
    if rt is None:
        out += ["  return;", "}"]
        return out
    out += ["  vd_stub_mode = 1; vd_stub_state = h;",
            f"  {rt.c_name()} r = {_gen_expr(rt)};",
            "  vd_stub_mode = 0;",
            '  vd_emit(" ->");']
    if rt.kind == "ptr":
        out.append(f"  vd_ptr_id(0, (const void *)r, {int(rt.is_string)});")
    else:
        out.append(f"  vd_el_{rt.key}(&r);")
    out += [f"  return ({ret})r;", "}"]
    return out
