"""Differential behaviour check of a candidate C function against an original.

Run inside the DecompilAI Docker image (clang 18 with ASan/UBSan):

    python3 -m decompilai.check --orig orig.c --cand cand.c --func func0

Prints a JSON verdict: no_compile, diverges, no_divergence_found,
inconclusive, unsupported or error_original. "no_divergence_found" is not a
proof of equivalence: it means none of the generated inputs showed a difference.
"""

import argparse
import json
import math
import os
import shutil
import subprocess
import tempfile

from .ctypes_model import Unsupported, read_signature
from .harness import extract_dictionary, generate

RUNTIME = os.path.join(os.path.dirname(__file__), "runtime")

BASE_FLAGS = ["-std=gnu11", "-O0", "-g", "-w", "-fno-omit-frame-pointer", "-ffp-contract=off"]
# The original also runs UBSan: inputs on which it has undefined behaviour are
# not valid inputs. The candidate is judged like a binary: wrapping signed
# arithmetic, but memory errors still count.
ORIG_FLAGS = ["-fsanitize=address,undefined", "-fno-sanitize-recover=all"]
CAND_FLAGS = ["-fsanitize=address", "-fwrapv"]

RUN_ENV = {
    "ASAN_OPTIONS": "abort_on_error=1:detect_leaks=0:malloc_fill_byte=0:"
    "max_malloc_fill_size=1048576:allocator_may_return_null=1:symbolize=0",
    "UBSAN_OPTIONS": "halt_on_error=1:abort_on_error=1:print_stacktrace=0:symbolize=0",
}

FLOAT_REL = 1e-5
FLOAT_ABS = 1e-6


def _compile(work, name, harness_c, src, extra, include=None):
    obj = os.path.join(work, name + ".o")
    exe = os.path.join(work, name)
    cmd = ["clang", *BASE_FLAGS, *extra, "-c", src, "-o", obj]
    if include:
        cmd[1:1] = ["-include", include]
    p = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return None, p.stderr
    link = ["clang", *BASE_FLAGS, *extra, "-I", RUNTIME, harness_c, obj, "-lm", "-o", exe]
    p = subprocess.run(link, capture_output=True, text=True, timeout=120)
    if p.returncode != 0:
        return None, p.stderr
    return exe, ""


PER_INPUT_TIMEOUT_S = 1
# An input on which the original needs more than this is too slow to judge:
# a candidate timeout there may be noise, not a different behaviour.
SLOW_US = PER_INPUT_TIMEOUT_S * 1_000_000 // 4


CORPUS_OFFSET = 1_000_000  # corpus inputs are numbered from here
CACHE = os.environ.get("VDEC_CACHE", os.path.join(os.getcwd(), "cache"))


def _dict_file(path, dictionary):
    """libFuzzer dictionary: the original's string and character constants."""
    toks = set(dictionary.get("strings", [])) | set(dictionary.get("lits", ""))
    with open(path, "w") as f:
        for t in sorted(toks):
            esc = "".join(c if 32 <= ord(c) < 127 and c not in '"\\' else f"\\x{ord(c) & 0xff:02x}"
                          for c in t)
            f.write(f'"{esc}"\n')


def build_corpus(orig_src, func, harness_c, dictionary, seconds=20, jobs=2, cache_only=False):
    """Coverage-guided exploration of the original with libFuzzer. Inputs that
    reach new code and do not crash are kept. The corpus is cached by the
    hash of the original, so later checks replay the same inputs."""
    import hashlib

    key = hashlib.sha256(f"{func}\n{orig_src}".encode()).hexdigest()[:20]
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


def _run(exe, n, seed, only=None, budget_ms=60000, corpus=None, extra_env=None):
    if corpus:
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
    except subprocess.TimeoutExpired as e:
        stdout = (e.stdout or b"").decode("utf-8", "replace") if isinstance(e.stdout, bytes) else (e.stdout or "")
    rows = {}
    for line in stdout.splitlines():
        parts = line.split("\t")
        if len(parts) != 5:
            continue
        rows[int(parts[0])] = (parts[1], parts[2].strip(), parts[3], int(parts[4]))
    return rows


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


def _rec_equal(a: str, b: str) -> bool:
    ta, tb = a.split(), b.split()
    return len(ta) == len(tb) and all(_tok_equal(x, y) for x, y in zip(ta, tb))


def _valid(status: str) -> bool:
    return status == "OK" or status.startswith("EXIT:")


def check(orig_src: str, cand_src: str, func: str = "func0", n: int = 2000,
          seed: int = 1, min_valid: int = 20, prelude: str = None,
          budget_ms: int = 60000, use_dictionary: bool = True,
          corpus_seconds: int = 0, corpus_max: int = 0,
          stop_on_timeout: bool = False, details: bool = True,
          trace: bool = False, corpus_cache_only: bool = False) -> dict:
    """Compare the candidate with the original on the same inputs.

    The defaults are the full check used for measurements. A reward during
    training can pass a smaller `n`, `corpus_max` (replay at most that many
    corpus inputs), `stop_on_timeout` (the candidate stops at its first
    timeout) and `details=False` (no counterexample dump). Random inputs are
    numbered from the seed, so a smaller `n` runs a prefix of the full set.
    `trace=True` adds every compared input with its candidate run time and
    divergence kind, so cheaper settings can be scored from one full run.
    """
    import time
    t_start = time.time()
    work = tempfile.mkdtemp(prefix="vdec-")
    try:
        orig_c = os.path.join(work, "orig.c")
        cand_c = os.path.join(work, "cand.c")
        with open(orig_c, "w") as f:
            f.write(orig_src)
        with open(cand_c, "w") as f:
            f.write(cand_src)
        try:
            sig = read_signature(orig_c, func)
        except Unsupported as e:
            return {"verdict": "unsupported", "reason": str(e)}
        harness_c = os.path.join(work, "harness.c")
        dictionary = extract_dictionary(orig_src, func) if use_dictionary else None
        with open(harness_c, "w") as f:
            f.write(generate(sig, dictionary))

        orig_exe, err = _compile(work, "orig", harness_c, orig_c, ORIG_FLAGS)
        if not orig_exe:
            return {"verdict": "error_original", "detail": err[-800:]}
        t_cc = time.time()
        cand_exe, err = _compile(work, "cand", harness_c, cand_c, CAND_FLAGS, include=prelude)
        t_cc = round(time.time() - t_cc, 3)
        if not cand_exe:
            return {"verdict": "no_compile", "detail": err[-800:],
                    "time_s": {"candidate_compile": t_cc}}

        env_o = {"VDEC_CORPUS_MAX": str(corpus_max)} if corpus_max else {}
        env_c = dict(env_o, **({"VDEC_STOP_ON_TIMEOUT": "1"} if stop_on_timeout else {}))
        corpus = None
        if corpus_seconds:
            corpus = build_corpus(orig_src, func, harness_c, dictionary, corpus_seconds,
                                  cache_only=corpus_cache_only)
        ro = _run(orig_exe, n, seed, budget_ms=budget_ms)
        ran = max(ro) + 1 if ro else 0
        if corpus:
            part = _run(orig_exe, 0, seed, budget_ms=budget_ms, corpus=corpus, extra_env=env_o)
            ro.update({CORPUS_OFFSET + k: v for k, v in part.items()})
        t_cand = time.time()
        rc = _run(cand_exe, ran, seed, budget_ms=2 * budget_ms, extra_env=env_c)
        if corpus and not (stop_on_timeout and any(v[0] == "TIMEOUT" for v in rc.values())):
            part = _run(cand_exe, 0, seed, budget_ms=2 * budget_ms, corpus=corpus, extra_env=env_c)
            rc.update({CORPUS_OFFSET + k: v for k, v in part.items()})
        t_cand = time.time() - t_cand
        ran += sum(1 for k in ro if k >= CORPUS_OFFSET)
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

        bad_orig = sum(1 for st, _, _, _ in ro.values() if not _valid(st))
        result = {"inputs": ran, "valid_inputs": len(valid), "compared": compared,
                  "original_invalid": bad_orig, "seed": seed,
                  "corpus_inputs": sum(1 for k in ro if k >= CORPUS_OFFSET),
                  "signature": f"{sig.ret_qual} {func}({', '.join(sig.params_qual)})",
                  "time_s": {"total": round(time.time() - t_start, 3),
                             "candidate_compile": t_cc, "candidate_run": round(t_cand, 3)}}
        if trace:
            result["trace"] = trace_rows
        if diverging:
            rank = {"status": 0, "timeout": 0, "outputs": 1, "stdout": 2}
            kinds = {}
            for _, k in diverging:
                kinds[k] = kinds.get(k, 0) + 1
            result["divergence_kinds"] = kinds
            # Show the first input with the most serious kind of difference.
            i, kind = min(diverging, key=lambda d: rank[d[1]])
            if not details:
                result.update({"verdict": "diverges", "diverging_inputs": len(diverging),
                               "first": {"index": i, "kind": kind}})
                return result
            if i >= CORPUS_OFFSET:
                k = i - CORPUS_OFFSET
                dump = _run(orig_exe, 0, seed, only=k, corpus=corpus).get(k, ("", "", "", 0))[1]
            else:
                dump = _run(orig_exe, n, seed, only=i).get(i, ("", "", "", 0))[1]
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


def main():
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--orig", required=True)
    ap.add_argument("--cand", required=True)
    ap.add_argument("--func", default="func0")
    ap.add_argument("-n", type=int, default=2000)
    ap.add_argument("--seed", type=int, default=1)
    ap.add_argument("--prelude", default=None,
                    help="header force-included into the candidate (e.g. Ghidra types)")
    ap.add_argument("--corpus-seconds", type=int, default=0,
                    help="build (or reuse) a coverage-guided corpus of the original")
    a = ap.parse_args()
    with open(a.orig) as f:
        orig = f.read()
    with open(a.cand) as f:
        cand = f.read()
    print(json.dumps(check(orig, cand, a.func, a.n, a.seed, prelude=a.prelude,
                           corpus_seconds=a.corpus_seconds), indent=2))


if __name__ == "__main__":
    main()
