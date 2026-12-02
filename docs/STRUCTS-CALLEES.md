# Structs, callees and binaries

Two `check()` options, off by default, let the checker handle real code: functions that take structs (lists, trees, records) and functions that call other functions. With both off, verdicts are unchanged. With them on, nothing changes for a function they do not concern.

```python
from decompilai.check import check
result = check(orig_src, cand_src, func="find", structs=True, callees=True)
```

```sh
python3 -m decompilai.check --orig orig.c --cand cand.c --func find --structs --callees
```

## `structs=True`

**What is supported:**
- Structs reached through pointers or passed by value, including self-referential ones (lists, trees, graphs).
- Fields that are scalars, enums, pointers (to scalars, strings or structs), nested structs, or arrays of those.
- `void *`, treated as a byte buffer.
- Typedefs, including typedefs of anonymous structs and of scalars (`size_t`).

**Still unsupported:** unions, bit-fields, function pointers, flexible array members, and structs defined in system headers (`FILE`). The verdict is then `unsupported`, with the reason.

**How inputs are built:**
- **Shape from the type.** A pointer to a struct gets one struct or an array of them (NULL on 1 input in 16). Each pointer field to a struct gets NULL, a new node or, on some inputs, a node made earlier, so sharing and cycles occur too.
- **Size and density vary per input,** from empty lists to deep trees.
- **Orderings the type does not show.** On half of the inputs, the first numeric field of each struct is sorted along a walk of the structure: in order for nodes with two or more child pointers, in list order otherwise, and in index order for arrays. Valid binary search trees and sorted lists are therefore common. Inputs that break the ordering still count, since the candidate must agree with the original wherever the original is defined.
- **Replay and fuzzing.** Every choice is recorded, so the input bank replays struct inputs exactly, and the libFuzzer corpus can steer shapes too.

**How outputs are compared:** field by field along everything reachable from the arguments and the return value. Shared and cyclic nodes appear as references to the same object (`@A2+0`). Nodes the function allocates are compared by structure, not by address.

**Candidates define their own types.** Field names and type names may differ from the original's; the layout and the values must agree.

## `callees=True`

- **Callees defined with the original** (helpers, often `static`) are linked into the candidate as weak definitions. A candidate that calls `helper(x)`, as decompiled code does, runs the original's helper. A candidate that defines `helper` itself uses its own.
- **Callees the original only declares** (no definition anywhere, and not in the C library) are replaced on both sides by a model, an uninterpreted function:
  - each call is recorded as `CALL name args`: scalars by value, strings by content, other pointers by object identity;
  - the result depends only on the input, the callee and the arguments, so the original and the candidate get the same answer to the same call;
  - a writable pointer to a number gets a value written through it, as an out-parameter would;
  - calls are compared as a multiset, since C leaves the order in which arguments are evaluated unspecified.
- **Locals start as zero** on both sides in this mode. Reading one before writing it is undefined behaviour that the sanitizers do not catch.
- **A non-void function that can end without returning a value** gives `unsupported`.

The result says which callees were linked and which modelled: `result["callees"]`.

## Binary mode

With `orig_binary=` and `signature=`, both options work against compiled code. The signature text may define the structs the function takes and declare the functions it calls, as debug information or a decompiler's recovered types would give them:

```python
sig = """
typedef struct node { int key; struct node *left, *right; } Node;
int lookup(const char *name, int k);
int find(Node *root, int key);
"""
check(None, cand_src, func="find", orig_binary="find.o", signature=sig,
      structs=True, callees=True)
```

**Callees in binary mode:**
- Declared callees that the object calls, and that the C library does not provide, get models. Variadic ones get stubs that abort, so the inputs that reach them are invalid.
- The object's other functions are linked weak into the candidate.
- The stack is zeroed before each call.

## Measured on real code

These figures are from the accompanying paper (Section 7). Each function was checked against itself and against up to five single-edit mutants. "Checkable" means no divergence found on at least 50 valid inputs.

| Functions | Checkable, options off | Checkable, options on | Mutants caught |
|---|---|---|---|
| AnghaBench, source (5,000) | 2.8% | 67.0% | 69.0% |
| AnghaBench, gcc `-O2` binary (5,000) | 0.0% | 65.1% | 67.7% |
| GitHub repositories from 2026, source (3,000) | 2.2% | 7.5% | 56.8% |

On the GitHub sample, 38% of the functions are in files that need headers their repositories do not contain.

**Remaining disagreements** of a function with itself:
- 16 of 5,000 in source mode;
- 4.0% in binary mode, against its own `-O2` build.

These come from code without one defined behaviour: values that depend on addresses, reads of unset variables (in an optimised binary these live in registers), and library functions declared with the wrong type.

## Limits

- **Stripped binaries.** Binary mode was measured with the exact types. For stripped binaries, the types must come from a decompiler, and how often its recovered layouts are good enough has not been measured.
- **Struct out-parameters of modelled callees** are not written.
- **Ordered fill sorts one key per struct.** Other invariants, such as balanced heights or length fields that must match a list, are met only by chance or by the fuzzer.
- **Values that depend on addresses** are compared as plain numbers.
