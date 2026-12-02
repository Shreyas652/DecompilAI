"""Tests for the opt-in struct and callee support (docs/STRUCTS-CALLEES.md).

They compile C with clang, gcc and the sanitizers, so run them in the Docker image:

    docker run --rm --network none decompilai python3 -m unittest discover -s /opt/decompilai/tests -v
"""

import os
import shutil
import tempfile
import unittest

from decompilai import check as C
from decompilai.ctypes_model import Unsupported, read_signature
from decompilai.harness import extract_dictionary, generate

N = 400

BST = """
#include <stdlib.h>
typedef struct node { int key; struct node *left, *right; } Node;
int func0(Node *root, int key) {
    if (!root) return 0;
    if (key == root->key) return 1;
    return key < root->key ? func0(root->left, key) : func0(root->right, key);
}
"""
BST_ITER = """
struct tn { int k; struct tn *l, *r; };
int func0(struct tn *t, int key) {
    while (t) { if (t->k == key) return 1; t = key < t->k ? t->l : t->r; }
    return 0;
}
"""
BST_SWAPPED = """
struct tn { int k; struct tn *l, *r; };
int func0(struct tn *t, int key) {
    while (t) { if (t->k == key) return 1; t = key < t->k ? t->r : t->l; }
    return 0;
}
"""
INSERT = """
#include <stdlib.h>
struct node { int key; struct node *left, *right; };
struct node *func0(struct node *root, int key) {
    if (!root) { struct node *n = malloc(sizeof *n); n->key = key; n->left = n->right = NULL; return n; }
    if (key < root->key) root->left = func0(root->left, key);
    else if (key > root->key) root->right = func0(root->right, key);
    return root;
}
"""
INSERT_ITER = """
#include <stdlib.h>
struct N { int k; struct N *a, *b; };
struct N *func0(struct N *root, int key) {
    struct N **pp = &root;
    while (*pp) { if (key < (*pp)->k) pp = &(*pp)->a; else if (key > (*pp)->k) pp = &(*pp)->b; else return root; }
    struct N *n = malloc(sizeof *n); n->k = key; n->a = n->b = 0; *pp = n; return root;
}
"""
INSERT_NO_DUP_CHECK = INSERT_ITER.replace("else if (key > (*pp)->k) pp = &(*pp)->b; else return root;",
                                          "else pp = &(*pp)->b;")
# Typedef of an anonymous struct, a macro-sized char array, an enum, a nested struct.
RECORDS = """
#include <string.h>
#define NAMELEN 8
typedef struct { int x, y; } Point;
enum colour { RED, GREEN, BLUE };
struct item { char name[NAMELEN]; Point p; enum colour c; const struct item *next; };
int func0(const struct item *it) {
    int n = 0;
    for (; it; it = it->next)
        n += (int)strlen(it->name) + it->p.x * (it->c == GREEN);
    return n;
}
"""
RECORDS_CAND = """
#include <string.h>
typedef struct { int a, b; } P2;
struct it2 { char nm[8]; P2 q; int col; struct it2 *nx; };
int func0(struct it2 *it) {
    int n = 0;
    while (it) { n += strlen(it->nm); if (it->col == 1) n += it->q.a; it = it->nx; }
    return n;
}
"""
UNION = "union u { int i; float f; };\nint func0(union u *p) { return p->i; }\n"
BY_VALUE = "struct p { int x; };\nint func0(struct p v) { return v.x; }\n"
HEADER_STRUCT = "#include <stdio.h>\nint func0(FILE *f) { return f != 0; }\n"
BITFIELD = "struct b { int x : 3; };\nint func0(struct b *p) { return p->x; }\n"
# Falls off the end on x == 0: its result there is undefined (seen in AnghaBench).
NO_RETURN = "struct s { int v; };\nint func0(struct s *p, int x) { if (x) return p->v; }\n"
# Structs by value, in and out; void * as a byte buffer; a type from wchar.h.
RECT = """
typedef struct { int x, y, w, h; } rect;
rect func0(rect a, rect b) {
    rect r;
    r.x = a.x > b.x ? a.x : b.x; r.y = a.y > b.y ? a.y : b.y;
    int x2 = a.x + a.w < b.x + b.w ? a.x + a.w : b.x + b.w;
    int y2 = a.y + a.h < b.y + b.h ? a.y + a.h : b.y + b.h;
    r.w = x2 > r.x ? x2 - r.x : 0; r.h = y2 > r.y ? y2 - r.y : 0;
    return r;
}
"""
RECT_CAND = """
struct R { int a, b, c, d; };
static int mx(int p, int q) { return p > q ? p : q; }
static int mn(int p, int q) { return p < q ? p : q; }
struct R func0(struct R s, struct R t) {
    struct R o = { mx(s.a, t.a), mx(s.b, t.b), 0, 0 };
    int x2 = mn(s.a + s.c, t.a + t.c), y2 = mn(s.b + s.d, t.b + t.d);
    if (x2 > o.a) o.c = x2 - o.a;
    if (y2 > o.b) o.d = y2 - o.b;
    return o;
}
"""
RECT_BAD = RECT_CAND.replace("if (y2 > o.b)", "if (y2 >= o.b)").replace("o.d = y2 - o.b;", "o.d = y2 - o.b + 1;")
CHECKSUM = """
#include <stddef.h>
unsigned func0(const void *data, size_t n) {
    const unsigned char *p = data; unsigned s = 0;
    for (size_t i = 0; i < n; i++) s = s * 31 + p[i];
    return s;
}
"""
CHECKSUM_BAD = CHECKSUM.replace("s * 31", "s * 33")
WIDE = """
#include <wchar.h>
struct cell { wint_t ch; int width; };
int func0(const struct cell *c) { return c && c->ch == L'x' ? c->width : 0; }
"""

HELPER = """
static int tbl[4] = {3, 1, 4, 1};
static int scale(int x) { return tbl[x & 3] * x; }
int func0(int a, int b) { return scale(a) - scale(b); }
"""
HELPER_CAND = "int scale(int);\nint func0(int a, int b) { int x = scale(a); return x - scale(b); }\n"
HELPER_CAND_BAD = "int scale(int);\nint func0(int a, int b) { return scale(a) - scale(a); }\n"
HELPER_CAND_OWN = """
static int scale(int x) { return x; }
int func0(int a, int b) { return scale(a) - scale(b); }
"""
EXTERN = """
int lookup(const char *name, int k);
void log_event(int code);
int func0(const char *s, int k) {
    int v = lookup(s, k);
    if (v < 0) { log_event(1); return -1; }
    return v + lookup(s, k + 1);
}
"""
EXTERN_CAND = """
int lookup(const char *, int);
void log_event(int);
int func0(const char *s, int k) {
    int v = lookup(s, k);
    if (v >= 0) return v + lookup(s, k + 1);
    log_event(1);
    return -1;
}
"""
EXTERN_NO_LOG = EXTERN_CAND.replace("    log_event(1);\n", "")
EXTERN_WRONG_ARG = EXTERN_CAND.replace("lookup(s, k + 1)", "lookup(s, k - 1)")
LIST_PRED = """
struct node { int v; struct node *next; };
int keep(int v);
int func0(struct node *p) { int n = 0; for (; p; p = p->next) if (keep(p->v)) n++; return n; }
"""
LIST_PRED_CAND = """
struct node { int v; struct node *next; };
int keep(int);
int func0(struct node *p) { int n = 0; while (p) { n += keep(p->v) != 0; p = p->next; } return n; }
"""
SCALAR = "int func0(int x, const char *s) { return x + (s ? s[0] : 0); }\n"


def sig_of(src, **kw):
    d = tempfile.mkdtemp()
    try:
        path = os.path.join(d, "orig.c")
        with open(path, "w") as f:
            f.write(src)
        return read_signature(path, "func0", **kw)
    finally:
        shutil.rmtree(d)


class Structs(unittest.TestCase):
    def test_off_by_default(self):
        r = C.check(BST, BST_ITER, n=50)
        self.assertEqual(r["verdict"], "unsupported")

    def test_equivalent_trees(self):
        for orig, cand in ((BST, BST_ITER), (INSERT, INSERT_ITER)):
            r = C.check(orig, cand, n=N, structs=True)
            self.assertEqual(r["verdict"], "no_divergence_found", r)
            self.assertEqual(r["structs"], ["struct node"])
            self.assertGreater(r["valid_inputs"], N * 0.9)

    def test_wrong_trees(self):
        for orig, cand in ((BST, BST_SWAPPED), (INSERT, INSERT_NO_DUP_CHECK)):
            r = C.check(orig, cand, n=N, structs=True)
            self.assertEqual(r["verdict"], "diverges", r)

    def test_typedefs_arrays_enums_nested(self):
        r = C.check(RECORDS, RECORDS_CAND, n=N, structs=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(r["structs"], ["Point", "struct item"])

    def test_still_unsupported(self):
        for src, why in ((UNION, "union"), (HEADER_STRUCT, "header"), (BITFIELD, "bit-field"),
                         (NO_RETURN, "without returning")):
            r = C.check(src, src, n=20, structs=True)
            self.assertEqual(r["verdict"], "unsupported", src)
            self.assertIn(why, r["reason"])

    def test_by_value_and_void_pointers(self):
        r = C.check(BY_VALUE, BY_VALUE, n=N, structs=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(C.check(RECT, RECT_CAND, n=N, structs=True)["verdict"], "no_divergence_found")
        self.assertEqual(C.check(RECT, RECT_BAD, n=N, structs=True)["verdict"], "diverges")
        r = C.check(CHECKSUM, CHECKSUM, n=N, structs=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(C.check(CHECKSUM, CHECKSUM_BAD, n=N, structs=True)["verdict"], "diverges")

    def test_header_types_in_struct(self):
        """A struct field typed from a system header the harness does not
        include by itself (wint_t, from wchar.h)."""
        r = C.check(WIDE, WIDE, n=N, structs=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)

    def test_harness_unchanged_without_structs(self):
        """The options change nothing for a function they do not concern."""
        plain = generate(sig_of(SCALAR), extract_dictionary(SCALAR, "func0"))
        opted = generate(sig_of(SCALAR, structs=True, callees=True), extract_dictionary(SCALAR, "func0"))
        self.assertEqual(plain, opted)

    def test_bank_replays_struct_inputs(self):
        bank = tempfile.mkdtemp()
        try:
            r = C.check(BST, BST_SWAPPED, n=N, structs=True, bank=bank, bank_record=True)
            self.assertEqual(r["verdict"], "diverges")
            self.assertGreater(r["bank"]["added"], 0)
            # The bank alone (n=0 random inputs) reproduces the divergence.
            r2 = C.check(BST, BST_SWAPPED, n=0, min_valid=1, structs=True, bank=bank)
            self.assertEqual(r2["verdict"], "diverges", r2)
        finally:
            shutil.rmtree(bank)


class Callees(unittest.TestCase):
    def test_off_by_default(self):
        self.assertEqual(C.check(HELPER, HELPER_CAND, n=50)["verdict"], "no_compile")
        self.assertEqual(C.check(EXTERN, EXTERN_CAND, n=50)["verdict"], "error_original")

    def test_linked_helper(self):
        r = C.check(HELPER, HELPER_CAND, n=N, callees=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(r["callees"], {"linked": ["scale"], "modelled": []})
        self.assertEqual(C.check(HELPER, HELPER_CAND_BAD, n=N, callees=True)["verdict"], "diverges")
        # A candidate that defines the helper itself uses its own definition.
        self.assertEqual(C.check(HELPER, HELPER_CAND_OWN, n=N, callees=True)["verdict"], "diverges")

    def test_modelled_callees(self):
        r = C.check(EXTERN, EXTERN_CAND, n=N, callees=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(r["callees"], {"linked": [], "modelled": ["log_event", "lookup"]})
        for cand in (EXTERN_NO_LOG, EXTERN_WRONG_ARG):
            r = C.check(EXTERN, cand, n=N, callees=True)
            self.assertEqual(r["verdict"], "diverges", cand)
            self.assertIn("CALL lookup", r["first"]["original"]["outputs"])

    def test_structs_and_callees(self):
        r = C.check(LIST_PRED, LIST_PRED_CAND, n=N, structs=True, callees=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(r["callees"]["modelled"], ["keep"])


class Binary(unittest.TestCase):
    """Binary mode: the original is compiled code; the struct definitions and
    the callee declarations come with the signature (as debug information or
    a decompiler's recovered types would give them)."""

    @classmethod
    def setUpClass(cls):
        cls.d = tempfile.mkdtemp()

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.d)

    def build(self, src, name, *flags, exe=False):
        import subprocess
        c = os.path.join(self.d, name + ".c")
        out = os.path.join(self.d, name + ("" if exe else ".o"))
        with open(c, "w") as f:
            f.write(src + ("\nint main(void) { return 0; }\n" if exe else ""))
        subprocess.run(["gcc", "-w", *flags, *([] if exe else ["-c"]), c, "-o", out], check=True)
        return out

    def check_bin(self, binary, sig, cand, **kw):
        return C.check(None, cand, func="func0", n=N, orig_binary=binary, signature=sig, **kw)

    BST_SIG = ("typedef struct node { int key; struct node *left, *right; } Node;"
               " int func0(Node *root, int key);")
    EXT_SIG = "int lookup(const char *name, int k); void log_event(int code); int func0(const char *s, int k);"

    def test_structs(self):
        o = self.build(BST, "bst", "-O2")
        self.assertEqual(self.check_bin(o, self.BST_SIG, BST_ITER)["verdict"], "unsupported")
        self.assertEqual(self.check_bin(o, self.BST_SIG, BST_ITER, structs=True)["verdict"],
                         "no_divergence_found")
        self.assertEqual(self.check_bin(o, self.BST_SIG, BST_SWAPPED, structs=True)["verdict"],
                         "diverges")
        e = self.build(BST, "bste", "-O2", exe=True)
        self.assertEqual(self.check_bin(e, self.BST_SIG, BST_ITER, structs=True)["verdict"],
                         "no_divergence_found")
        o = self.build(RECT, "rect", "-O2")
        sig = "typedef struct { int x, y, w, h; } rect; rect func0(rect a, rect b);"
        self.assertEqual(self.check_bin(o, sig, RECT_CAND, structs=True)["verdict"], "no_divergence_found")
        self.assertEqual(self.check_bin(o, sig, RECT_BAD, structs=True)["verdict"], "diverges")

    def test_callees(self):
        o = self.build(EXTERN, "ext", "-O2")
        r = self.check_bin(o, self.EXT_SIG, EXTERN_CAND, callees=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(r["callees"]["modelled"], ["log_event", "lookup"])
        self.assertEqual(self.check_bin(o, self.EXT_SIG, EXTERN_NO_LOG, callees=True)["verdict"],
                         "diverges")
        o = self.build(HELPER, "help", "-O0")
        r = self.check_bin(o, "int func0(int a, int b);", HELPER_CAND, callees=True)
        self.assertEqual(r["verdict"], "no_divergence_found", r)
        self.assertEqual(r["callees"]["linked"], ["scale"])
        self.assertEqual(self.check_bin(o, "int func0(int a, int b);", HELPER_CAND_BAD,
                                        callees=True)["verdict"], "diverges")


if __name__ == "__main__":
    unittest.main()
