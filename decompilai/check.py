"""Differential behaviour check of a candidate C function against an original.

Run inside the DecompilAI Docker image (clang 18 with ASan/UBSan):

    python3 -m decompilai.check --orig orig.c --cand cand.c --func func0
    python3 -m decompilai.check --orig-binary orig.o --signature "int func0(int)" --cand cand.c

Prints a JSON verdict: no_compile, diverges, no_divergence_found,
inconclusive, unsupported or error_original (and, in binary mode only,
unverifiable). "no_divergence_found" is not a proof of equivalence: it means
none of the generated inputs showed a difference.

Opt-in options (all off by default, so existing results and the training
reward do not change): `numeric_strings` (numeric string inputs for
originals that parse numbers), `bank` / `bank_record` (the per-function input
bank), and `orig_binary` (check against compiled code instead of source).
See research/CHECKER-UPGRADES.md.
"""

import argparse
import hashlib
import json
import math
import os
import re
import shutil
import subprocess
import tempfile

from .ctypes_model import Unsupported, read_signature, read_signature_decl
from .harness import calls_number_parser, extract_dictionary, generate, symbol_is_number_parser

RUNTIME = os.path.join(os.path.dirname(__file__), "runtime")

BASE_FLAGS = ["-std=gnu11", "-O0", "-g", "-w", "-fno-omit-frame-pointer", "-ffp-contract=off"]
# The original also runs UBSan: inputs on which it has undefined behaviour are
# not valid inputs. The candidate is judged like a binary: wrapping signed
# arithmetic, but memory errors still count.
ORIG_FLAGS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
CAND_FLAGS = ["-fsanitize=address", "-fwrapv"]
# Binary mode: the harness around the original's object code. The object
# itself is not instrumented; ASan's interceptors (strlen, memcpy, ...) and
# its allocator (for heap snapshots) still apply to it.
BIN_HARNESS_FLAGS = ["-fsanitize=address"]
# Binary mode: the candidate rebuilt with UBSan and without -fwrapv, run only
# on diverging inputs (see _probe).
PROBE_FLAGS = ORIG_FLAGS

RUN_ENV = {
    "ASAN_OPTIONS": "abort_on_error=1:detect_leaks=0:malloc_fill_byte=0:"
    "max_malloc_fill_size=1048576:allocator_may_return_null=1:symbolize=0",
    "UBSAN_OPTIONS": "halt_on_error=1:abort_on_error=1:print_stacktrace=0:symbolize=0",
}

FLOAT_REL = 1e-5
FLOAT_ABS = 1e-6


def _compile(work, name, harness_c, src, extra, include=None, objs=()):
    obj = os.path.join(work, name + ".o")
    exe = os.path.join(work, name)
    cmd = ["clang", *BASE_FLAGS, *extra, "-c", src, "-o", obj]
    if include:
        cmd[1:1] = ["-include", include]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return None, p.stderr
    link = ["clang", *BASE_FLAGS, *extra, "-I", RUNTIME, harness_c, obj, *objs, "-lm", "-o", exe]
    p = subprocess.run(link, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return None, p.stderr
    return exe, ""


PER_INPUT_TIMEOUT_S = 1
# An input on which the original needs more than this is too slow to judge:
# a candidate timeout there may be noise, not a different behaviour.
SLOW_US = PER_INPUT_TIMEOUT_S * 1_000_000 // 4


CORPUS_OFFSET = 1_000_000  # corpus inputs are numbered from here
BANK_OFFSET = 2_000_000  # input-bank inputs are numbered from here
CACHE = os.environ.get("VDEC_CACHE", os.path.join(os.getcwd(), "cache"))
BANK_ADD_MAX = 4  # inputs added to the bank by one diverging check


def func_key(orig_src, func):
    """Cache key of a function given as source (corpus and bank)."""
    return hashlib.sha256(f"{func}\n{orig_src}".encode()).hexdigest()[:20]


def binary_key(orig_binary, func, sig_text):
    """Cache key of a function given as a binary and a signature."""
    from .binary import file_digest

    return hashlib.sha256(f"bin\n{func}\n{sig_text}\n{file_digest(orig_binary)}".encode()).hexdigest()[:20]


def _dict_file(path, dictionary):
    """libFuzzer dictionary: the original's string and character constants."""
    toks = set(dictionary.get("strings", [])) | set(dictionary.get("lits", ""))
    with open(path, "w") as f:
        for t in sorted(toks):
            esc = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else f"\\x{ord(c) & 0xff:02x}"
                          for c in t)
            f.write(f'"{esc}"\n')


def build_corpus(orig_src, func, harness_c, dictionary, seconds=20, jobs=2, cache_only=False,
                 key=None):
    """Coverage-guided exploration of the original with libFuzzer. Inputs that
    reach new code and do not crash are kept. The corpus is cached by the
    hash of the original (or `key`), so later checks replay the same inputs."""
    key = key or func_key(orig_src, func)
    out = os.path.join(CACHE, "corpus", key)
    if os.path.isdir(out) and os.listdir(out):
        return out
    if cache_only:
        return None
    work = tempfile.mkdtemp(prefix="vdec-fuzz-")
    try:
        orig_c = os.path.join(work, "orig.c")
        with open(orig_c, "w") as f:
            f.write(orig_src)
        exe = os.path.join(work, "fuzz")
        cmd = ["clang", *BASE_FLAGS, "-fsanitize=fuzzer,address,undefined",
               "-fno-sanitize-recover=all", "-DVD_FUZZ", "-I", RUNTIME,
               harness_c, orig_c, "-lm", "-o", exe]
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=180)
        if p.returncode != 0:
            return None
        dict_path = os.path.join(work, "dict")
        _dict_file(dict_path, dictionary or {})
        tmp_corpus = os.path.join(work, "corpus")
        os.makedirs(tmp_corpus)
        os.makedirs(os.path.join(work, "art"))
        args = [exe, tmp_corpus, f"-fork={jobs}", "-ignore_crashes=1", "-ignore_timeouts=1",
                "-ignore_ooms=1", f"-max_total_time={seconds}", "-timeout=1",
                "-rss_limit_mb=2048", "-use_value_profile=1", "-close_fd_mask=3",
                f"-artifact_prefix={work}/art/"]
        if os.path.getsize(dict_path):
            args.append(f"-dict={dict_path}")
        env = dict(os.environ, **RUN_ENV)
        try:
            subprocess.run(args, capture_output=True, env=env, timeout=seconds + 60, cwd=work)
        except subprocess.TimeoutExpired:
            pass
        files = sorted(os.listdir(tmp_corpus))[:2000]
        os.makedirs(out, exist_ok=True)
        for name in files:
            shutil.copy(os.path.join(tmp_corpus, name), os.path.join(out, name))
        return out
    finally:
        shutil.rmtree(work, ignore_errors=True)


def _run(exe, n, seed, only=None, budget_ms=60000, corpus=None, extra_env=None, tapes=None,
         stderr_out=None):
    if tapes:
        args = [exe, "--tapes", tapes] + ([str(only)] if only is not None else [])
    elif corpus:
        args = [exe, "--corpus", corpus] + ([str(only)] if only is not None else [])
    else:
        args = [exe, str(n), str(seed)] + ([str(only)] if only is not None else [])
    env = dict(os.environ, **RUN_ENV, VDEC_BUDGET_MS=str(budget_ms),
               VDEC_TIMEOUT_S=str(PER_INPUT_TIMEOUT_S), **(extra_env or {}))
    try:
        p = subprocess.run(args, capture_output=True, text=True, env=env,
                           timeout=budget_ms / 1000 + 4 * PER_INPUT_TIMEOUT_S + 30,
                           errors="replace")
        stdout = p.stdout
        if stderr_out is not None:
            stderr_out.append(p.stderr or "")
    except subprocess.TimeoutExpired as e:
        stdout = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    rows = {}
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        rows[int(parts[0])] = (parts[1], parts[2].strip(), parts[3], int(parts[4]))
    return rows


def _run_index(exe, i, n, seed, corpus=None, bank_dir=None, extra_env=None):
    """Run one input by its global index (random, corpus or bank)."""
    if i >= BANK_OFFSET:
        k = i - BANK_OFFSET
        return _run(exe, 0, seed, only=k, tapes=bank_dir, extra_env=extra_env).get(k)
    if i >= CORPUS_OFFSET:
        k = i - CORPUS_OFFSET
        return _run(exe, 0, seed, only=k, corpus=corpus, extra_env=extra_env).get(k)
    return _run(exe, n, seed, only=i, extra_env=extra_env).get(i)


def _tok_equal(a: str, b: str) -> bool:
    if a == b:
        return True
    if a.startswith("f:") and b.startswith("f:"):
        try:
            x, y = float(a[2:]), float(b[2:])
        except ValueError:
            return False
        if math.isnan(x) and math.isnan(y):
            return True
        return abs(x - y) <= max(FLOAT_ABS, FLOAT_REL * max(abs(x), abs(y)))
    return False


def _calls_unordered(tokens: list) -> list:
    """Opt-in callee models: their calls compared as a multiset, not in order.

    A model's answer depends only on the input, the callee and the arguments,
    so the order of calls changes nothing it returns; and C leaves the order
    in which a call's arguments are evaluated unspecified (gcc evaluates
    `f(a(), b())` right to left, clang left to right). Records without
    modelled calls are unchanged."""
    if "CALL" not in tokens:
        return tokens
    calls, rest, cur = [], [], None
    for t in tokens:
        if t == "CALL":
            cur = [t]
            calls.append(cur)
        elif cur is not None and t != "RET":
            cur.append(t)
        else:
            cur = None
            rest.append(t)
    return [t for c in sorted(calls, key=" ".join) for t in c] + rest


def _rec_equal(a: str, b: str) -> bool:
    ta, tb = _calls_unordered(a.split()), _calls_unordered(b.split())
    return len(ta) == len(tb) and all(_tok_equal(x, y) for x, y in zip(ta, tb))


def _valid(status: str) -> bool:
    return status == "OK" or status.startswith("EXIT:")


# ---------- the input bank (opt-in) ----------
#
# A per-function directory of inputs that once exposed a wrong answer, stored
# as value tapes (see vdec_rt.h): cache/bank/<key>/<sha>.tape. Every check
# with `bank` on replays it first. Its version is a hash of its contents, so
# a result says exactly which bank it saw.

def bank_root(bank):
    """The bank directory for check()'s `bank` argument: True for the default
    (cache/bank), or a path."""
    if not bank:
        return None
    return os.path.join(CACHE, "bank") if bank is True else str(bank)


def _bank_files(bank_dir):
    if not bank_dir or not os.path.isdir(bank_dir):
        return []
    return sorted(f for f in os.listdir(bank_dir) if f.endswith(".tape"))


def bank_version(bank_dir):
    """(version, number of inputs). The version is "empty" for no inputs,
    else the first 12 hex digits of a hash over the sorted tapes."""
    files = _bank_files(bank_dir)
    if not files:
        return "empty", 0
    h = hashlib.sha256()
    for name in files:
        with open(os.path.join(bank_dir, name), "rb") as f:
            h.update(name.encode() + b"\0" + f.read() + b"\0")
    return h.hexdigest()[:12], len(files)


def bank_summary(root):
    """The whole bank under `root`: functions, inputs and one version for all
    (a hash of the functions' versions), e.g. for the reward server."""
    root = bank_root(root)
    funcs = sorted(d for d in os.listdir(root)) if root and os.path.isdir(root) else []
    h = hashlib.sha256()
    total = 0
    for key in funcs:
        v, k = bank_version(os.path.join(root, key))
        if k:
            h.update(f"{key}:{v}\n".encode())
            total += k
    return {"root": root, "functions": sum(1 for f in funcs if _bank_files(os.path.join(root, f))),
            "inputs": total, "version": h.hexdigest()[:12] if total else "empty"}


def _bank_store(bank_dir, tape: bytes) -> bool:
    """Add one tape; False if it was there already."""
    if not tape:
        return False
    os.makedirs(bank_dir, exist_ok=True)
    name = hashlib.sha256(tape).hexdigest()[:20] + ".tape"
    path = os.path.join(bank_dir, name)
    if os.path.exists(path):
        return False
    tmp = f"{path}.{os.getpid()}.tmp"
    with open(tmp, "wb") as f:
        f.write(tape)
    os.replace(tmp, path)
    return True


def _record(orig_exe, indices, n, seed, corpus, bank_dir, work, env=None):
    """Record the tapes of these inputs (random or corpus) into the bank."""
    added = 0
    for i in indices:
        if i >= BANK_OFFSET:
            continue  # already in the bank
        path = os.path.join(work, f"tape-{i}")
        _run_index(orig_exe, i, n, seed, corpus=corpus,
                   extra_env=dict(env or {}, VDEC_TAPE_OUT=path))
        if os.path.exists(path):
            with open(path, "rb") as f:
                added += _bank_store(bank_dir, f.read())
    return added


# ---------- building the original ----------

class _Original:
    """The original, built into a harness: from source, or from a binary."""

    def __init__(self, work, orig_src, func, prelude=None, use_dictionary=True,
                 numeric_strings=False, orig_binary=None, signature=None,
                 signature_prelude=None, binary_dictionary=True, structs=False,
                 callees=False):
        self.work, self.func, self.src = work, func, orig_src
        self.binary = orig_binary
        self.kind = "source"
        self.stubs = []
        self.callee_info = {}  # opt-in callees: {"linked": [...], "modelled": [...]}
        self.exe = None
        self.error = None  # (verdict, field, text) when the original cannot be used
        orig_c = None
        if orig_src is not None:
            orig_c = os.path.join(work, "orig.c")
            with open(orig_c, "w") as f:
                f.write(orig_src)
        if orig_binary is not None:
            from .binary import BinaryError, elf_kind

            try:
                self.kind = elf_kind(orig_binary)
            except (BinaryError, OSError) as e:
                self.error = ("error_original", "detail", str(e))
                return
        try:
            if signature:
                self.sig = read_signature_decl(signature, func, signature_prelude,
                                               structs=structs, callees=callees)
            elif orig_c is not None:
                self.sig = read_signature(orig_c, func, structs=structs, callees=callees)
            else:
                raise Unsupported("binary mode needs the function's signature")
        except Unsupported as e:
            self.error = ("unsupported", "reason", str(e))
            return
        self.sig_text = f"{self.sig.ret_qual} {func}({', '.join(self.sig.params_qual)})"
        self.dict_from = None
        if not use_dictionary:
            self.dictionary = None
        elif orig_binary is not None and (binary_dictionary or orig_src is None):
            from .binary import extract_dictionary_binary

            self.dictionary = extract_dictionary_binary(orig_binary, func)
            self.dict_from = "binary"
        else:
            self.dictionary = extract_dictionary(orig_src, func)
            self.dict_from = "source"
        self.numeric = False
        if numeric_strings:
            if orig_binary is not None:
                from .binary import undefined_symbols

                self.numeric = any(symbol_is_number_parser(s) for s in undefined_symbols(orig_binary))
            else:
                self.numeric = calls_number_parser(orig_src)
        self.harness_c = os.path.join(work, "harness.c")
        with open(self.harness_c, "w") as f:
            f.write(generate(self.sig, self.dictionary, numeric=self.numeric,
                             loader=self.kind == "executable"))
        # The candidate's harness: the same, except that a loaded original is
        # called through a pointer and the candidate is linked in.
        self.cand_harness_c = self.harness_c
        if self.kind == "executable":
            self.cand_harness_c = os.path.join(work, "harness_cand.c")
            with open(self.cand_harness_c, "w") as f:
                f.write(generate(self.sig, self.dictionary, numeric=self.numeric))
        self.key = (func_key(orig_src, func) if orig_binary is None
                    else binary_key(orig_binary, func, self.sig_text))
        if self.sig.records or self.sig.functions:
            # The opt-in generators read fuzzer bytes and tapes differently.
            self.key = hashlib.sha256(f"{self.key}+structs+callees".encode()).hexdigest()[:20]
        self.env_objs = []
        # Opt-in structs and callees: local variables start as zero on both
        # sides. Reading one before writing it is undefined behaviour that the
        # sanitizers miss, and real code does it (e.g. a kernel macro turned
        # into a call that receives an unset `flags`); without this, the
        # original's two builds disagree with each other.
        self.extra = (["-ftrivial-auto-var-init=zero"]
                      if orig_binary is None and (self.sig.records or self.sig.functions) else [])
        self.models = []
        if orig_binary is None:
            exe, err = _compile(work, "orig", self.harness_c, orig_c, ORIG_FLAGS + self.extra)
            if callees and self.sig.functions:
                try:
                    exe, err = self._callees(work, orig_c, func, exe, err)
                except Unsupported as e:
                    self.error = ("unsupported", "reason", str(e))
                    return
        elif self.kind == "object":
            from .binary import BinaryError, link_object, prepare_object

            try:
                self.obj = prepare_object(work, orig_binary, func)
                if callees and self.sig.functions:
                    self._binary_models(orig_binary)
                exe, err, self.stubs = link_object(work, "orig", self.harness_c, self.obj,
                                                   BASE_FLAGS, BIN_HARNESS_FLAGS)
                if exe and callees:
                    self._binary_env(work, orig_binary, func)
            except BinaryError as e:
                exe, err = None, str(e)
            except Unsupported as e:
                self.error = ("unsupported", "reason", str(e))
                return
        else:
            from .binary import BinaryError, copy_executable, defines

            exe, err = None, ""
            try:
                if not defines(orig_binary, func):
                    raise BinaryError(f"the binary does not define {func}")
                self.loaded = copy_executable(work, orig_binary)
                exe, err = _link_harness(work, "orig", self.harness_c, BIN_HARNESS_FLAGS)
            except BinaryError as e:
                err = str(e)
        if not exe:
            self.error = ("error_original", "detail", err[-800:])
            return
        self.exe = exe

    def _callees(self, work, orig_c, func, exe, err):
        """Opt-in callees (source mode). Functions the original declares but
        nobody defines (they show up as undefined at link time) get models in
        the harness; the original's other defined functions are given to the
        candidate as weak definitions, so it calls the original's callees
        unless it defines them itself. Returns the original's (exe, err)."""
        from .binary import _UNDEF_RE

        declared = {n for n, f in self.sig.functions.items() if not f.defined}
        models = []
        if not exe:
            missing = set(_UNDEF_RE.findall(err or ""))
            if not missing:
                return exe, err
            unknown = sorted(missing - declared)
            if unknown:
                raise Unsupported("undefined symbols the original does not declare as "
                                  "functions: " + ", ".join(unknown[:8]))
            models = [self.sig.functions[n] for n in sorted(missing)]
            with open(self.harness_c, "w") as f:
                f.write(generate(self.sig, self.dictionary, numeric=self.numeric, models=models))
            exe, err = _compile(work, "orig", self.harness_c, orig_c, ORIG_FLAGS + self.extra)
            if not exe:
                return exe, err
        defined = sorted(n for n, f in self.sig.functions.items() if f.defined)
        if defined:
            self.env_objs = [_callee_object(work, orig_c, func, self.extra)]
        self.callee_info = {"linked": defined, "modelled": [m.name for m in models]}
        return exe, err

    def _binary_models(self, orig_binary):
        """Opt-in callees, binary object: the functions the object calls but
        does not define, and that the signature declares, get models in the
        harness (instead of stubs that abort)."""
        from .binary import _UNDEF_RE

        # Only what the C library does not provide (as in source mode, where
        # the failed link says which): a trial link of the harness and object.
        trial = subprocess.run(["clang", *BASE_FLAGS, *BIN_HARNESS_FLAGS, "-I", RUNTIME,
                                self.harness_c, self.obj, "-lm", "-o",
                                os.path.join(self.work, "trial")],
                               capture_output=True, text=True, timeout=120)
        missing = set(_UNDEF_RE.findall(trial.stderr))
        # A variadic callee keeps its stub (inputs that reach it are invalid).
        self.models = [f for n, f in sorted(self.sig.functions.items())
                       if not f.defined and n in missing and not f.variadic]
        if self.models:
            with open(self.harness_c, "w") as f:
                f.write(generate(self.sig, self.dictionary, numeric=self.numeric,
                                 models=self.models))

    def _binary_env(self, work, orig_binary, func):
        """Opt-in callees, binary object: the object's other functions, weak,
        for the candidate to call; and the stubs, weak too."""
        nm = subprocess.run(["llvm-nm", "--defined-only", orig_binary], capture_output=True,
                            text=True, timeout=60)
        linked = sorted({r[-1] for r in (line.split() for line in nm.stdout.splitlines())
                         if len(r) >= 3 and r[-2] in "Tt" and r[-1] != func
                         and re.fullmatch(r"[A-Za-z_]\w*", r[-1])})
        self.env_objs = [_weak_env(work, orig_binary, func, "binary_callees.o")]
        stubs_o = os.path.join(work, "orig_stubs.o")
        if self.stubs and os.path.exists(stubs_o):
            weak = os.path.join(work, "orig_stubs_weak.o")
            if subprocess.run(["llvm-objcopy", "--weaken", stubs_o, weak],
                              capture_output=True, timeout=60).returncode == 0:
                self.env_objs.append(weak)
        self.callee_info = {"linked": linked, "modelled": [m.name for m in self.models],
                            "stubbed": [s["symbol"] for s in self.stubs if s["kind"] == "function"]}

    def env(self):
        """Extra environment for running the original's harness."""
        if self.kind == "executable":
            return {"VDEC_BINARY": self.loaded, "VDEC_BINARY_FUNC": self.func}
        return {}

    def info(self):
        """The binary-mode part of a result."""
        out = {"kind": self.kind, "dictionary": self.dict_from}
        if self.stubs:
            out["stubs"] = self.stubs
        return out


def _callee_object(work, orig_c, func, extra=()):
    """The original's other functions, for linking into the candidate: the
    original compiled like the candidate, with `func` renamed out of the way,
    file-local (static) functions and variables made global, and every
    definition weak, so the candidate's own definitions win."""
    raw = os.path.join(work, "callees_raw.o")
    p = subprocess.run(["clang", *BASE_FLAGS, *CAND_FLAGS, *extra, "-c", orig_c, "-o", raw],
                       capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        raise Unsupported("the original's callees do not compile: " + p.stderr[-300:])
    return _weak_env(work, raw, func, "callees.o")


def _weak_env(work, raw, func, name):
    """An object's definitions for linking into the candidate: `func` renamed
    out of the way, file-local symbols made global, everything weak."""
    out = os.path.join(work, name)
    nm = subprocess.run(["llvm-nm", "--defined-only", raw], capture_output=True, text=True,
                        timeout=60)
    local = sorted({r[-1] for r in (line.split() for line in nm.stdout.splitlines())
                    if len(r) >= 3 and r[-2] in "tdbr" and re.fullmatch(r"[A-Za-z_]\w*", r[-1])})
    args = [f"--redefine-sym={func}=vd_orig_shadow_{func}"]
    args += [f"--globalize-symbol={n}" for n in local if n != func]
    p = subprocess.run(["llvm-objcopy", *args, raw, out + ".tmp"], capture_output=True,
                       text=True, timeout=60)
    if p.returncode == 0:
        p = subprocess.run(["llvm-objcopy", "--weaken", out + ".tmp", out], capture_output=True,
                           text=True, timeout=60)
    if p.returncode != 0:
        raise Unsupported("llvm-objcopy failed on the callees: " + p.stderr[-300:])
    return out


def _link_harness(work, name, harness_c, extra):
    """A harness with no function linked in (the loader maps the binary)."""
    exe = os.path.join(work, name)
    link = ["clang", *BASE_FLAGS, *extra, "-I", RUNTIME, harness_c, "-ldl", "-lm", "-o", exe]
    p = subprocess.run(link, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return None, p.stderr
    return exe, ""


# Ordinary builds of the candidate, without sanitizers or -fwrapv, linked
# like the original binary: what "the same code with the same undefined
# behaviour" can compute.
EXPLAIN_BUILDS = [("gcc", "-O0"), ("gcc", "-O1"), ("gcc", "-O2"), ("gcc", "-O3"),
                  ("clang", "-O0"), ("clang", "-O2")]


def _outputs(rec):
    """A record without the input dump that a single-input run adds."""
    if rec.startswith("IN"):
        k = rec.find(" RET")
        return rec[k + 1:] if k >= 0 else ""
    return rec


def _same_row(a, b):
    return a is not None and b is not None and a[0] == b[0] \
        and _rec_equal(_outputs(a[1]), _outputs(b[1])) and a[2] == b[2]


def _explain_exes(work, cand_c, orig, prelude):
    """Executables holding both the original and an ordinary build of the
    candidate (as `vd_cand`, chosen with VDEC_CAND=1), one per EXPLAIN_BUILDS
    entry. Both run in the same executable, so an over-read past a harness
    object sees the same bytes (ASan's chunk headers differ between
    executables)."""
    from .binary import BinaryError, link_object, prepare_object

    disp_c = os.path.join(work, "harness_dispatch.c")
    with open(disp_c, "w") as f:
        f.write(generate(orig.sig, orig.dictionary, numeric=orig.numeric,
                         loader=orig.kind == "executable", dispatch=True,
                         models=getattr(orig, "models", None) or None))
    exes = []
    for cc, opt in EXPLAIN_BUILDS:
        name = f"explain_{cc}{opt[1:]}"
        obj = os.path.join(work, name + ".o")
        cmd = [cc, "-std=gnu11", "-w", opt, "-c", cand_c, "-o", obj]
        if prelude:
            cmd[1:1] = ["-include", prelude]
        if subprocess.run(cmd, capture_output=True, timeout=120).returncode != 0:
            continue
        try:
            local = prepare_object(work, obj, orig.sig.name, out_name=name + "_k.o")
            renamed = os.path.join(work, name + "_r.o")
            p = subprocess.run(["llvm-objcopy", f"--redefine-sym={orig.sig.name}=vd_cand",
                                local, renamed], capture_output=True, timeout=60)
            if p.returncode != 0:
                continue
            objs = [renamed] if orig.kind == "executable" else [orig.obj, renamed]
            extra = ["-ldl"] if orig.kind == "executable" else []
            exe, _, _ = link_object(work, name, disp_c, objs, BASE_FLAGS, BIN_HARNESS_FLAGS + extra)
        except BinaryError:
            exe = None
        if exe:
            exes.append(exe)
    return exes


def _run_indices(exe, indices, seed, bank_dir=None, extra_env=None, budget_ms=60000,
                 reports=None):
    """Run some inputs (global indices: random or bank) in one process per
    kind of input. Returns {index: row}. With `reports` (a dict), each
    input's sanitizer output on stderr is stored there."""
    out = {}
    rand = sorted(i for i in indices if i < CORPUS_OFFSET)
    bank = sorted(i - BANK_OFFSET for i in indices if i >= BANK_OFFSET)
    env = dict(extra_env or {})
    if reports is not None:
        env["VDEC_MARK_STDERR"] = "1"
    for offset, local, kw in ((0, rand, {}), (BANK_OFFSET, bank, {"tapes": bank_dir})):
        if not local or (offset and not bank_dir):
            continue
        err = [] if reports is not None else None
        rows = _run(exe, local[-1] + 1 if not offset else 0, seed, budget_ms=budget_ms,
                    extra_env=dict(env, VDEC_INDICES=",".join(map(str, local))),
                    stderr_out=err, **kw)
        out.update({offset + k: v for k, v in rows.items()})
        if err:
            for part in err[0].split("\n@@vdec ")[1:]:
                head, _, body = part.partition("\n")
                if head.strip().isdigit():
                    reports[offset + int(head)] = body
    return out


def _report_kind(text):
    """What a sanitizer report on stderr is about: "stack" (a stack object of
    the function), "heap" (a heap or harness object), "memory" (another
    memory error, e.g. SEGV), "ub" (UBSan) or "" (none)."""
    if "AddressSanitizer" in text:
        if re.search(r"stack-buffer-(?:overflow|underflow)|stack-use-after|"
                     r"dynamic-stack-buffer-overflow", text):
            return "stack"
        if re.search(r"heap-buffer-overflow|heap-use-after-free|double-free|"
                     r"attempting free", text):
            return "heap"
        return "memory"
    if re.search(r"runtime error: index -?\d+ out of bounds for type", text):
        return "stack"  # UBSan's bounds check: a fixed-size (local) array
    if "runtime error:" in text:
        return "ub"
    return ""


def _probe(work, cand_c, orig, prelude, diverging, seed, bank_dir, ro):
    """Binary mode: the original has no sanitizers, so an input on which it
    has undefined behaviour or a memory error (an input source mode drops as
    invalid) cannot be recognised from the original alone; on it the
    original's result is whatever its compiler made of the UB.

    The diverging inputs are run on the candidate rebuilt with UBSan and ASan
    and without -fwrapv. Where that reports nothing, the divergence stands.
    Otherwise, by what the report is about:

    - a heap or harness object: the original is run again with every harness
      object ending at an inaccessible page (VDEC_FENCE). If it crashes, it
      reads or writes past the object too, and the input is excluded, as
      ASan excludes it in source mode.
    - the function's own stack: the original's stack cannot be checked, so
      the input is excluded (counted in "excluded_stack").
    - anything else, or a heap error the fenced original does not share: the
      input is excluded only if the UB explains the difference, that is, if
      an ordinary build of the candidate (EXPLAIN_BUILDS, no sanitizers, no
      -fwrapv, uninstrumented like the original and run in the same
      executable as it) gives the original's result on it. A candidate that
      is wrong on an overflowing input in a way no build reproduces is still
      caught.

    Returns (excluded indices, info)."""
    info = {"diverging": len(diverging), "sanitizer_reports": 0, "excluded": 0}
    exe, _ = _compile(work, "probe", orig.cand_harness_c, cand_c, PROBE_FLAGS, include=prelude)
    if not exe:  # e.g. the candidate needs -fwrapv to compile: no evidence either way
        info["error"] = "probe build failed"
        return set(), info
    idx = [i for i, _ in diverging]
    reports = {}
    rows = _run_indices(exe, idx, seed, bank_dir, reports=reports)
    flagged = [i for i in idx if i not in rows or not _valid(rows[i][0])]
    info["sanitizer_reports"] = len(flagged)
    if not flagged:
        return set(), info
    kinds = {i: _report_kind(reports.get(i, "")) for i in flagged}
    excluded = {i for i in flagged if kinds[i] == "stack"}
    info["excluded_stack"] = len(excluded)
    heap = [i for i in flagged if kinds[i] == "heap"]
    if heap:
        fenced = _run_indices(orig.exe, heap, seed, bank_dir,
                              extra_env=dict(orig.env(), VDEC_FENCE="1"))
        both = {i for i in heap if i in fenced and fenced[i][0].startswith(("CRASH", "SNAPCRASH"))}
        info["excluded_fence"] = len(both)
        excluded |= both
    left = set(flagged) - excluded
    if left:
        explained = set()
        for e in _explain_exes(work, cand_c, orig, prelude):
            if not left:
                break
            env = orig.env()
            eo = _run_indices(e, sorted(left), seed, bank_dir, extra_env=env)
            ec = _run_indices(e, sorted(left), seed, bank_dir, extra_env=dict(env, VDEC_CAND="1"))
            same = {i for i in left if _same_row(eo.get(i), ec.get(i))}
            explained |= same
            left -= same
        info["excluded_explained"] = len(explained)
        excluded |= explained
    info["excluded"] = len(excluded)
    return excluded, info


def check(orig_src: str, cand_src: str, func: str = "func0", n: int = 2000,
          seed: int = 1, min_valid: int = 20, prelude: str = None,
          budget_ms: int = 60000, use_dictionary: bool = True,
          corpus_seconds: int = 0, corpus_max: int = 0,
          stop_on_timeout: bool = False, details: bool = True,
          trace: bool = False, corpus_cache_only: bool = False,
          numeric_strings: bool = False, bank=None, bank_record: bool = False,
          orig_binary: str = None, signature: str = None, signature_prelude: str = None,
          binary_dictionary: bool = True, ub_probe: bool = True,
          structs: bool = False, callees: bool = False) -> dict:
    """Compare the candidate with the original on the same inputs.

    The defaults are the full check used for measurements. A reward during
    training can pass a smaller `n`, `corpus_max` (replay at most that many
    corpus inputs), `stop_on_timeout` (the candidate stops at its first
    timeout) and `details=False` (no counterexample dump). Random inputs are
    numbered from the seed, so a smaller `n` runs a prefix of the full set.
    `trace=True` adds every compared input with its candidate run time and
    divergence kind, so cheaper settings can be scored from one full run.

    Opt-in options (off by default; each adds a key to the result when on):

    - `numeric_strings`: if the original calls atof, strtod, atoi, strtol,
      sscanf or the like, 30% of its string inputs are well-formed numbers.
    - `bank`: True (cache/bank) or a directory: replay the function's input
      bank before the other inputs. `bank_record=True` adds the diverging
      inputs of this check to it. The result's "bank" says which version
      (content hash) was replayed.
    - `orig_binary`: path of the original as an x86-64 ELF object or
      executable; `orig_src` may then be None. `signature` (a C declaration,
      parsed with `signature_prelude` if given) is required without source.
      The dictionary comes from the binary (`binary_dictionary=False` takes it
      from `orig_src` instead, for validation). No libFuzzer corpus is used.
      With `ub_probe`, divergences only on inputs where the candidate itself
      has undefined behaviour give "unverifiable" (see _probe).
    - `structs` (source mode): functions that take pointers to structs, such
      as lists and trees, instead of "unsupported" (docs/STRUCTS-
      CALLEES.md). The result's "structs" lists the struct types generated.
    - `callees` (source mode): the candidate is linked with the original's
      other functions as its callees, and functions the original only
      declares are modelled. The result's "callees" says which is which.
    """
    import time
    t_start = time.time()
    work = tempfile.mkdtemp(prefix="vdec-")
    binary = orig_binary is not None
    try:
        cand_c = os.path.join(work, "cand.c")
        with open(cand_c, "w") as f:
            f.write(cand_src)
        orig = _Original(work, orig_src, func, prelude=prelude, use_dictionary=use_dictionary,
                         numeric_strings=numeric_strings, orig_binary=orig_binary,
                         signature=signature, signature_prelude=signature_prelude,
                         binary_dictionary=binary_dictionary, structs=structs,
                         callees=callees)
        tag = {"mode": "binary"} if binary else {}
        if orig.error:
            verdict, field, text = orig.error
            return {"verdict": verdict, field: text, **tag}
        harness_c, orig_exe = orig.harness_c, orig.exe
        t_cc = time.time()
        cand_exe, err = _compile(work, "cand", orig.cand_harness_c, cand_c,
                                 CAND_FLAGS + getattr(orig, "extra", []),
                                 include=prelude, objs=orig.env_objs)
        t_cc = round(time.time() - t_cc, 3)
        if not cand_exe:
            return {"verdict": "no_compile", "detail": err[-800:],
                    "time_s": {"candidate_compile": t_cc}, **tag}

        env_o = {"VDEC_CORPUS_MAX": str(corpus_max)} if corpus_max else {}
        env_c = dict(env_o, **({"VDEC_STOP_ON_TIMEOUT": "1"} if stop_on_timeout else {}))
        env_bank_c = {"VDEC_STOP_ON_TIMEOUT": "1"} if stop_on_timeout else {}
        env_orig = orig.env()
        env_o = dict(env_o, **env_orig)
        corpus = None
        if corpus_seconds and not binary:
            corpus = build_corpus(orig_src, func, harness_c, orig.dictionary, corpus_seconds,
                                  cache_only=corpus_cache_only, key=orig.key)
        bank_dir = os.path.join(bank_root(bank), orig.key) if bank else None
        bank_before = bank_version(bank_dir) if bank else None
        use_bank = bool(bank and bank_before[1])

        ro = {}
        if use_bank:  # the bank first
            part = _run(orig_exe, 0, seed, budget_ms=budget_ms, tapes=bank_dir, extra_env=env_orig)
            ro.update({BANK_OFFSET + k: v for k, v in part.items()})
        part = _run(orig_exe, n, seed, budget_ms=budget_ms, extra_env=env_orig or None)
        ran = max(part) + 1 if part else 0
        ro.update(part)
        if corpus:
            part = _run(orig_exe, 0, seed, budget_ms=budget_ms, corpus=corpus, extra_env=env_o)
            ro.update({CORPUS_OFFSET + k: v for k, v in part.items()})
        t_cand = time.time()
        rc = {}
        if use_bank:
            part = _run(cand_exe, 0, seed, budget_ms=2 * budget_ms, tapes=bank_dir,
                        extra_env=env_bank_c)
            rc.update({BANK_OFFSET + k: v for k, v in part.items()})
        if not (use_bank and stop_on_timeout and any(v[0] == "TIMEOUT" for v in rc.values())):
            rc.update(_run(cand_exe, ran, seed, budget_ms=2 * budget_ms, extra_env=env_c))
        if corpus and not (stop_on_timeout and any(v[0] == "TIMEOUT" for v in rc.values())):
            part = _run(cand_exe, 0, seed, budget_ms=2 * budget_ms, corpus=corpus, extra_env=env_c)
            rc.update({CORPUS_OFFSET + k: v for k, v in part.items()})
        t_cand = time.time() - t_cand
        n_corpus = sum(1 for k in ro if CORPUS_OFFSET <= k < BANK_OFFSET)
        n_bank = sum(1 for k in ro if k >= BANK_OFFSET)
        ran += n_corpus + n_bank
        valid = [i for i, (st, _, _, us) in ro.items() if _valid(st) and us < SLOW_US]
        valid_set = set(valid)
        compared, diverging = 0, []
        for i in valid:
            if i not in rc:
                continue  # candidate ran out of time budget before this input
            compared += 1
            so, rec_o, out_o, _ = ro[i]
            sc, rec_c, out_c, _ = rc[i]
            # Most serious difference first: crash/timeout, then wrong results or
            # memory, then only different printed output.
            if so != sc:
                diverging.append((i, "timeout" if sc == "TIMEOUT" else "status"))
            elif not _rec_equal(rec_o, rec_c):
                diverging.append((i, "outputs"))
            elif out_o != out_c:
                diverging.append((i, "stdout"))
        if trace:
            kind_of = dict(diverging)
            # [index, candidate microseconds, kind], in run order. kind is "" when
            # the outputs agree and "-" when the input is not compared (the
            # original was invalid or slow on it); the candidate still ran it.
            trace_rows = [[i, rc[i][3], kind_of.get(i, "" if i in valid_set else "-")]
                          for i in sorted(rc)]

        excluded, probe_info = set(), None
        if binary and ub_probe and diverging:
            excluded, probe_info = _probe(work, cand_c, orig, prelude, diverging, seed,
                                          bank_dir, ro)
            diverging = [d for d in diverging if d[0] not in excluded]
            compared -= len(excluded)
            if trace:
                trace_rows = [[i, us, "-" if i in excluded else k] for i, us, k in trace_rows]
        bad_orig = sum(1 for st, _, _, _ in ro.values() if not _valid(st))
        result = {"inputs": ran, "valid_inputs": len(valid), "compared": compared,
                  "original_invalid": bad_orig, "seed": seed,
                  "corpus_inputs": n_corpus,
                  "signature": orig.sig_text,
                  "time_s": {"total": round(time.time() - t_start, 3),
                             "candidate_compile": t_cc, "candidate_run": round(t_cand, 3)}}
        if binary:
            result["mode"] = "binary"
            result["binary"] = orig.info()
            if probe_info:
                result["ub_probe"] = probe_info
        if numeric_strings:
            result["numeric_strings"] = orig.numeric
        if orig.sig.records:
            result["structs"] = sorted(orig.sig.records)
        if orig.callee_info:
            result["callees"] = orig.callee_info
        if bank:
            result["bank"] = {"version": bank_before[0], "inputs": n_bank}
        if trace:
            result["trace"] = trace_rows
        rank = {"status": 0, "timeout": 0, "outputs": 1, "stdout": 2}
        first = None
        if diverging:
            kinds = {}
            for _, k in diverging:
                kinds[k] = kinds.get(k, 0) + 1
            result["divergence_kinds"] = kinds
            # The first input with the most serious kind of difference (stable sort).
            ordered = sorted(diverging, key=lambda d: rank[d[1]])
            first = ordered[0]
            if bank and bank_record:
                added = _record(orig_exe, [i for i, _ in ordered[:BANK_ADD_MAX]], n, seed,
                                corpus, bank_dir, work, env_orig)
                result["bank"]["added"] = added
                if added:
                    result["bank"]["version_after"] = bank_version(bank_dir)[0]
        if diverging:
            i, kind = first
            if not details:
                result.update({"verdict": "diverges", "diverging_inputs": len(diverging),
                               "first": {"index": i, "kind": kind}})
                return result
            if i >= BANK_OFFSET:
                k = i - BANK_OFFSET
                dump = _run(orig_exe, 0, seed, only=k, tapes=bank_dir,
                            extra_env=env_orig or None).get(k, ("", "", "", 0))[1]
            elif i >= CORPUS_OFFSET:
                k = i - CORPUS_OFFSET
                dump = _run(orig_exe, 0, seed, only=k, corpus=corpus).get(k, ("", "", "", 0))[1]
            else:
                dump = _run(orig_exe, n, seed, only=i,
                            extra_env=env_orig or None).get(i, ("", "", "", 0))[1]
            in_part = dump.split(" RET", 1)[0].strip()
            result.update({
                "verdict": "diverges",
                "diverging_inputs": len(diverging),
                "first": {
                    "index": i,
                    "kind": kind,
                    "input": in_part[:600],
                    "original": {"status": ro[i][0], "outputs": ro[i][1][:600],
                                 "stdout_hex": ro[i][2][:200]},
                    "candidate": {"status": rc[i][0], "outputs": rc[i][1][:600],
                                  "stdout_hex": rc[i][2][:200]},
                },
            })
        elif compared < min_valid and excluded:
            # Binary mode: too few inputs left once those the original may
            # have undefined behaviour on are set aside.
            result["verdict"] = "unverifiable"
            result["reason"] = (f"only {compared} inputs compared; on {len(excluded)} more the "
                                f"candidate has undefined behaviour or a memory error, so the "
                                f"original binary (no sanitizers) may have it too")
        elif compared < min_valid:
            result["verdict"] = "inconclusive"
            if ran and bad_orig > ran // 2:
                result["reason"] = (f"the original crashes or has undefined behaviour on "
                                    f"{bad_orig} of {ran} inputs")
            else:
                result["reason"] = f"only {compared} inputs compared"
        else:
            result["verdict"] = "no_divergence_found"
        return result
    finally:
        shutil.rmtree(work, ignore_errors=True)


def bank_add(orig_src, func, indices, seed=1, n=2000, bank=True, use_dictionary=True,
             numeric_strings=False, corpus_seconds=0, prelude=None, orig_binary=None,
             signature=None, signature_prelude=None, binary_dictionary=True,
             structs=False, callees=False):
    """Add inputs, by their index in a check's result (e.g. result["first"]
    ["index"]), to the function's bank. The generator options must be those of
    the check that produced the indices. Returns (inputs added, bank version)."""
    work = tempfile.mkdtemp(prefix="vdec-bank-")
    try:
        orig = _Original(work, orig_src, func, prelude=prelude, use_dictionary=use_dictionary,
                         numeric_strings=numeric_strings, orig_binary=orig_binary,
                         signature=signature, signature_prelude=signature_prelude,
                         binary_dictionary=binary_dictionary, structs=structs,
                         callees=callees)
        if orig.error:
            raise ValueError(f"cannot build the original: {orig.error[2][:300]}")
        corpus = None
        if corpus_seconds and orig_binary is None and any(CORPUS_OFFSET <= i < BANK_OFFSET for i in indices):
            corpus = build_corpus(orig_src, func, orig.harness_c, orig.dictionary,
                                  corpus_seconds, cache_only=True, key=orig.key)
        bank_dir = os.path.join(bank_root(bank), orig.key)
        added = _record(orig.exe, list(indices), n, seed, corpus, bank_dir, work, orig.env())
        return added, bank_version(bank_dir)[0]
    finally:
        shutil.rmtree(work, ignore_errors=True)


def bank_add_from_result(orig_src, func, result, **kw):
    """bank_add for the first diverging input of a check() result."""
    if result.get("verdict") != "diverges" or "first" not in result:
        return 0, None
    return bank_add(orig_src, func, [result["first"]["index"]], seed=result.get("seed", 1), **kw)


def bank_info(orig_src, func, bank=True, orig_binary=None, signature=None, signature_prelude=None):
    """(directory, version, number of inputs) of a function's bank."""
    if orig_binary is None:
        key = func_key(orig_src, func)
    else:
        sig = read_signature_decl(signature, func, signature_prelude)
        key = binary_key(orig_binary, func, f"{sig.ret_qual} {func}({', '.join(sig.params_qual)})")
    d = os.path.join(bank_root(bank), key)
    return (d, *bank_version(d))


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--orig", default=None, help="original C source")
    ap.add_argument("--orig-binary", default=None,
                    help="original as an x86-64 ELF object or executable (binary mode)")
    ap.add_argument("--signature", default=None,
                    help='the function\'s C declaration, e.g. "int func0(const char *)"; '
                         "required with --orig-binary and no --orig")
    ap.add_argument("--cand", required=True)
    ap.add_argument("--func", default="func0")
    ap.add_argument("-n", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--prelude", default=None,
                    help="header force-included into the candidate (e.g. Ghidra types)")
    ap.add_argument("--corpus-seconds", type=int, default=0,
                    help="build (or reuse) a coverage-guided corpus of the original")
    ap.add_argument("--numeric-strings", action="store_true",
                    help="numeric string inputs if the original parses numbers")
    ap.add_argument("--bank", default=None, help="input bank directory (replayed first)")
    ap.add_argument("--bank-record", action="store_true",
                    help="add this check's diverging inputs to the bank")
    ap.add_argument("--structs", action="store_true",
                    help="support pointers to structs (lists, trees) and structs by value")
    ap.add_argument("--callees", action="store_true",
                    help="link the original's helpers into the candidate; model declared callees")
    ap.add_argument("--signature-file", default=None,
                    help="read --signature from a file (e.g. struct definitions plus the declaration)")
    a = ap.parse_args()
    if not a.orig and not a.orig_binary:
        ap.error("give --orig or --orig-binary")
    orig = open(a.orig).read() if a.orig else None
    with open(a.cand) as f:
        cand = f.read()
    signature = open(a.signature_file).read() if a.signature_file else a.signature
    print(json.dumps(check(orig, cand, a.func, a.n, a.seed, prelude=a.prelude,
                           corpus_seconds=a.corpus_seconds, numeric_strings=a.numeric_strings,
                           bank=a.bank, bank_record=a.bank_record, orig_binary=a.orig_binary,
                           signature=signature, structs=a.structs, callees=a.callees), indent=2))


if __name__ == "__main__":
    main()
