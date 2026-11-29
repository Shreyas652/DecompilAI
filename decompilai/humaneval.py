"""Run the checker over HumanEval-Decompile.

    python3 -m decompilai.humaneval self    -> each original against itself
    python3 -m decompilai.humaneval mutants -> simple injected bugs, checker vs shipped tests
    python3 -m decompilai.humaneval ghidra  -> Ghidra pseudo-C against the original
    python3 -m decompilai.humaneval model results/gen/<name>.jsonl -> model outputs

Writes JSON lines to results/<mode>.jsonl. VDEC_DATA=<file> scores another set
in the same format (e.g. data/freshcode/freshcode-gcc-ghidra.json); its result
files get the set's name as a prefix. A set without shipped tests (no c_test)
records tests_pass as null.
"""

import json
import os
import re
import subprocess
import sys
import tempfile
from multiprocessing import Pool

from .check import BASE_FLAGS, CAND_FLAGS, check

DEFAULT_DATA = "data/humaneval-decompile/decompile-eval-executable-gcc-ghidra.json"
DATA = os.environ.get("VDEC_DATA", DEFAULT_DATA)
# Result files of another set are prefixed with its name, so they cannot overwrite these.
PREFIX = "" if DATA == DEFAULT_DATA else os.path.basename(DATA).split(".")[0].split("-")[0] + "-"
PRELUDE = os.path.join(os.path.dirname(__file__), "runtime", "ghidra_prelude.h")

# Each mutation changes one place in the function body.
MUTATIONS = [
    (r"<=", "<"), (r"(?<![<>=!])<(?![<=])", "<="), (r">=", ">"), (r"(?<![<>=!-])>(?![>=])", ">="),
    (r"==", "!="), (r"!=", "=="), (r"\+ 1\b", "+ 2"), (r"- 1\b", "- 2"),
    (r"\b1\b", "0"), (r"\b0\b", "1"), (r"&&", "||"), (r"\|\|", "&&"),
]


def load(opt="O0"):
    with open(DATA) as f:
        return [r for r in json.load(f) if r["type"] == opt]


def run_tests(func_src: str, test_src: str) -> bool:
    """Shipped tests: compile function + test main, pass if it exits 0 (None: no tests)."""
    if test_src is None:
        return None
    with tempfile.TemporaryDirectory() as d:
        src = os.path.join(d, "t.c")
        with open(src, "w") as f:
            f.write(func_src + "\n" + test_src)
        exe = os.path.join(d, "t")
        p = subprocess.run(["clang", *BASE_FLAGS, *CAND_FLAGS, src, "-lm", "-o", exe],
                           capture_output=True, text=True)
        if p.returncode != 0:
            return False
        try:
            r = subprocess.run([exe], capture_output=True, timeout=10,
                               env=dict(os.environ, ASAN_OPTIONS="detect_leaks=0"))
        except subprocess.TimeoutExpired:
            return False
        return r.returncode == 0


def mutants(src: str):
    body_start = src.find("func0")
    head, body = src[:body_start], src[body_start:]
    seen = set()
    for pat, rep in MUTATIONS:
        for m in re.finditer(pat, body):
            new = body[: m.start()] + re.sub(pat, rep, m.group(0), count=1) + body[m.end():]
            if new not in seen:
                seen.add(new)
                yield f"{pat}->{rep}@{m.start()}", head + new
            break  # first occurrence only, to keep the count manageable


BUDGET_MS = int(os.environ.get("VDEC_FUNC_BUDGET_MS", "30000"))
CORPUS_S = int(os.environ.get("VDEC_CORPUS_S", "0"))  # 0 = random inputs only


def safe_check(*args, **kw):
    kw.setdefault("corpus_seconds", CORPUS_S)
    try:
        return check(*args, budget_ms=BUDGET_MS, **kw)
    except Exception as e:  # one bad function must not stop the batch
        return {"verdict": "error", "detail": f"{type(e).__name__}: {e}"[:400]}


def job_self(r):
    res = safe_check(r["c_func"], r["c_func"], n=1000)
    return {"task_id": r["task_id"], **res}


def job_mutants(r):
    out = []
    for name, src in mutants(r["c_func"]):
        res = safe_check(r["c_func"], src, n=1000)
        out.append({"task_id": r["task_id"], "mutant": name,
                    "tests_pass": run_tests(src, r.get("c_test")),
                    "verdict": res["verdict"], "valid_inputs": res.get("valid_inputs"),
                    "first": res.get("first")})
    return out


def job_ghidra(r):
    res = safe_check(r["c_func"], r["input_asm_prompt"], n=1000, prelude=PRELUDE)
    return {"task_id": r["task_id"], "opt": r["type"],
            "tests_pass": run_tests_with_prelude(r["input_asm_prompt"], r.get("c_test")), **res}


def run_tests_with_prelude(func_src, test_src):
    if test_src is None:
        return None
    with open(PRELUDE) as f:
        return run_tests(f.read() + "\n" + func_src, test_src)


def candidate_variants(text: str):
    """Ways to read one model output, tried in order; the first that compiles is scored.

    Models trained on ExeBench (Decaf) answer with a "// Deps" section of guessed
    stubs, e.g. `int abs(float);` or `int FLT_EPSILON;`, then "// Source". With
    the real C headers in scope those stubs clash, which says nothing about the
    function's behaviour. The same lenient reading is applied to every model and
    each result records which variant was used.
    """
    yield "as_written", text
    if "// Source" in text:
        deps, src = text.split("// Source", 1)
        m = re.search(r"/\* Type definitions \*/(.*?)(/\* Variables and functions \*/|$)", deps, re.S)
        if m and m.group(1).strip():
            yield "types_and_source", m.group(1) + "\n" + src
        yield "source_only", src


def job_model(item):
    r, gen = item
    first = None
    for variant, cand in candidate_variants(gen["output"]):
        res = safe_check(r["c_func"], cand, n=1000, prelude=PRELUDE)
        first = first or (variant, cand, res)
        if res["verdict"] != "no_compile":
            break
    else:
        variant, cand, res = first
    return {"task_id": r["task_id"], "opt": r["type"], "model": gen["model"], "variant": variant,
            "sample": gen.get("sample"),
            "finish_reason": gen.get("finish_reason"),
            "tests_pass": run_tests_with_prelude(cand, r.get("c_test")), **res}


def main():
    mode = sys.argv[1]
    os.makedirs("results", exist_ok=True)
    all_rows = [r for opt in ("O0", "O1", "O2", "O3") for r in load(opt)]
    if mode == "model":
        # python3 -m decompilai.humaneval model results/gen/<name>.jsonl
        gen_path = sys.argv[2]
        by_key = {(r["task_id"], r["type"]): r for r in all_rows}
        with open(gen_path) as f:
            rows = [(by_key[(g["task_id"], g["opt"])], g) for g in map(json.loads, f)]
        path = f"results/{PREFIX}model-" + os.path.basename(gen_path)
        fn = job_model
    else:
        rows = all_rows if mode == "ghidra" else load("O0")
        limit = int(sys.argv[2]) if len(sys.argv) > 2 else None
        rows = rows[:limit] if limit else rows
        fn = {"self": job_self, "mutants": job_mutants, "ghidra": job_ghidra}[mode]
        path = f"results/{PREFIX}{mode}{'-corpus' if CORPUS_S else ''}.jsonl"
    with Pool(int(os.environ.get("VDEC_JOBS", "10"))) as pool, open(path, "w") as out:
        for res in pool.imap_unordered(fn, rows):
            for item in (res if isinstance(res, list) else [res]):
                out.write(json.dumps(item) + "\n")
                out.flush()
    print("wrote", path)


if __name__ == "__main__":
    main()
