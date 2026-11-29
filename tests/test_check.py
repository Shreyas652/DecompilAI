"""Checker tests. They compile C with clang and its sanitizers, so run them in
the Docker image:

    docker build -t decompilai .
    docker run --rm --network none decompilai python3 -m unittest discover -s /opt/decompilai/tests -v
"""

import os
import unittest

from decompilai.check import check

CASES = os.path.join(os.path.dirname(__file__), "cases")
N = 300  # inputs per check; small, so the suite stays fast


def read(name):
    with open(os.path.join(CASES, name)) as f:
        return f.read()


def run(orig, cand, **kw):
    kw.setdefault("n", N)
    kw.setdefault("budget_ms", 20000)
    return check(orig, cand, func="func0", **kw)


class Verdicts(unittest.TestCase):
    def test_identical_function_has_no_divergence(self):
        src = "int func0(int a, int b) { return a > b ? a - b : b - a; }"
        r = run(src, src)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertGreater(r["compared"], 0)

    def test_differently_written_equivalent_passes(self):
        orig = "int func0(int n) { int s = 0; for (int i = 1; i <= n; i++) s += i; return s; }"
        cand = "int func0(int n) { int s = 0; while (n > 0) { s += n; n--; } return s; }"
        self.assertEqual(run(orig, cand)["verdict"], "no_divergence_found")

    def test_saturating_add_bug_is_found(self):
        orig, cand = read("satadd_orig.c"), read("satadd_buggy.c")
        r = run(orig, cand)
        self.assertEqual(r["verdict"], "diverges", r)
        self.assertIn("first", r)

    def test_counterexample_is_reported(self):
        orig = "int func0(int x) { return x < 0 ? 0 : x; }"
        cand = "int func0(int x) { return x <= 0 ? -1 : x; }"
        r = check(orig, cand, func="func0", n=N, budget_ms=20000, details=True)
        self.assertEqual(r["verdict"], "diverges")
        first = r["first"]
        self.assertEqual(first["kind"], "outputs")
        self.assertIn("input", first)
        self.assertNotEqual(first["original"]["outputs"], first["candidate"]["outputs"])

    def test_candidate_that_does_not_compile(self):
        r = run("int func0(int x) { return x; }", "int func0(int x) { return x }")
        self.assertEqual(r["verdict"], "no_compile")

    def test_unsupported_signature(self):
        orig = "struct p { int x, y; }; int func0(struct p v) { return v.x + v.y; }"
        self.assertEqual(run(orig, orig)["verdict"], "unsupported")


class Behaviour(unittest.TestCase):
    def test_output_buffer_is_compared(self):
        orig = "void func0(int *a, int n) { for (int i = 0; i < n; i++) a[i] = i * i; }"
        cand = "void func0(int *a, int n) { for (int i = 0; i + 1 < n; i++) a[i] = i * i; }"
        r = run(orig, cand)
        self.assertEqual(r["verdict"], "diverges", r)
        self.assertEqual(r["first"]["kind"], "outputs")

    def test_printed_output_is_compared(self):
        orig = '#include <stdio.h>\nvoid func0(int x) { printf("%d\\n", x); }'
        cand = '#include <stdio.h>\nvoid func0(int x) { printf("%d \\n", x); }'
        r = run(orig, cand)
        self.assertEqual(r["verdict"], "diverges", r)
        self.assertEqual(r["first"]["kind"], "stdout")

    def test_inputs_with_undefined_behaviour_in_the_original_are_skipped(self):
        # Signed overflow is undefined in the original, so those inputs are not
        # valid; the wrapping candidate agrees on every other input.
        orig = "int func0(int x) { return x * 2; }"
        cand = "int func0(int x) { return (int)((unsigned)x << 1); }"
        r = run(orig, cand)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertGreater(r["original_invalid"], 0)

    def test_candidate_memory_error_is_a_divergence(self):
        orig = "int func0(const char *s) { int n = 0; while (s[n]) n++; return n; }"
        # Same result, but writes one byte past a heap buffer on every call.
        cand = ("#include <stdlib.h>\nint func0(const char *s) { char *p = malloc(4); p[4] = 1; free(p);"
                " int n = 0; while (s[n]) n++; return n; }")
        r = run(orig, cand)
        self.assertEqual(r["verdict"], "diverges", r)
        self.assertEqual(r["first"]["kind"], "status")

    def test_float_results_within_tolerance_match(self):
        orig = "float func0(float x) { return x / 3.0f; }"
        cand = "float func0(float x) { return x * (1.0f / 3.0f); }"
        self.assertEqual(run(orig, cand)["verdict"], "no_divergence_found")

    def test_ghidra_types_with_prelude(self):
        from decompilai.humaneval import PRELUDE
        orig = "unsigned int func0(unsigned int x) { return x ^ (x >> 1); }"
        cand = "uint func0(uint param_1) { return param_1 ^ param_1 >> 1; }"
        self.assertEqual(run(orig, cand, prelude=PRELUDE)["verdict"], "no_divergence_found")


if __name__ == "__main__":
    unittest.main()
