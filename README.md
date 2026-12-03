# DecompilAI

[![License: Apache 2.0](https://img.shields.io/badge/license-Apache%202.0-blue.svg)](LICENSE)

AI decompilation, checked for behaviour, not just tests.

[Quick start](#quick-start) · [How it works](#how-it-works) ·
[Good first issues](https://github.com/Shreyas652/DecompilAI/labels/good%20first%20issue) ·
[Contributing](CONTRIBUTING.md)

DecompilAI checks whether decompiled C code **behaves like the original
function**, without any tests.

A rewrite can compile and pass a function's shipped tests yet still behave
differently on other inputs. This checker runs the original and the candidate
side by side on many generated inputs and reports the first input where they
differ.

It was built as the reward for training a decompiler model with reinforcement
learning, and it works as a stand-alone evaluation tool too.

> **Status:** 0.1, research software. `no_divergence_found` means no
> difference was found on the inputs tried. It is **not a proof** of
> equivalence.

## Quick start

You need Docker. The checker compiles and runs the code it is given, so always
use the image and `--network none` (see [SECURITY.md](SECURITY.md)).

```sh
docker build -t decompilai .
docker run --rm --network none -v "$PWD/examples:/data:ro" -e VDEC_CACHE=/tmp/cache \
  decompilai python3 -m decompilai.check --orig orig.c --cand cand_bad.c
```

`cand_bad.c` has an off-by-one bound. The checker finds the input that shows
it:

```json
{
  "verdict": "diverges",
  "compared": 2000,
  "first": {
    "kind": "outputs",
    "input": "IN a0 i:101",
    "original":  { "status": "OK", "outputs": "RET i:100" },
    "candidate": { "status": "OK", "outputs": "RET i:101" }
  }
}
```

(Output shortened.) `cand_ok.c` gives `no_divergence_found`.

## How it works

1. **Read the signature** of the original function from clang's syntax tree.
2. **Generate a harness** that creates deterministic, seeded inputs:
   - integers biased towards boundaries, sizes and small values;
   - strings from several alphabets;
   - arrays, with zeroed extra room for output buffers;
   - the original's own constants, such as `100` above, and neighbouring values.
3. **Optionally add a fuzzer-built corpus.** libFuzzer explores the original
   for a few seconds and keeps the inputs that reach new code. The corpus is
   cached and replayed in later checks.
4. **Run both versions on every input**, each in a forked child process with a
   timeout:
   - the original with AddressSanitizer and UndefinedBehaviorSanitizer;
   - the candidate with AddressSanitizer and wrapping signed arithmetic, judged
     like a binary.
5. **Snapshot what the function can change:**
   - the return value;
   - the contents of every buffer passed in;
   - heap objects reachable from returned or stored pointers;
   - everything printed to stdout.
6. **Compare.**
   - Inputs on which the original crashes, has undefined behaviour or is too
     slow are not valid inputs, and are skipped.
   - On every other input, the candidate must behave the same. Floating-point
     values may differ by a small tolerance (relative 1e-5, absolute 1e-6).

## Verdicts

| Verdict | Meaning |
|---|---|
| `no_divergence_found` | Same behaviour on every valid input tried |
| `diverges` | Different on at least one input; reports the first, its kind (`status`, `timeout`, `outputs`, `stdout`) and how many inputs differ |
| `no_compile` | The candidate does not compile (compiler error included) |
| `inconclusive` | Too few valid inputs to judge, with the reason |
| `unsupported` | The signature uses a type the checker does not handle yet |
| `error_original` | The original itself does not compile |

## What it supports, and its limits

- **Language and platform:** C functions, x86-64 Linux, clang 18. The check is
  per function.
- **Types:**
  - Supported: integer, char, bool, float and double values, and pointers to
    them at any depth.
  - Not supported by default: structs, unions, arrays in signatures, function
    pointers and `void *`.
  - With `structs=True` (`--structs`): structs through pointers or by value,
    including lists and trees, and `void *` buffers. With `callees=True`
    (`--callees`): functions that call helpers or declared functions. On 5,000
    real AnghaBench functions these raise the share that can be checked from
    2.8% to 67%; see [docs/STRUCTS-CALLEES.md](docs/STRUCTS-CALLEES.md).
- **Global variables** are not compared.
- **The original is compiled from source by default.** An experimental binary
  mode checks against an object file or executable (see
  [docs/USAGE.md](docs/USAGE.md)).
- **Coverage depends on the inputs.** Behaviour reached only by rare inputs can
  be missed.
  - Known weak spot: strings that must hold well-formed decimal numbers, such
    as `"2.5"`.
  - The corpus option helps; more inputs and a longer corpus raise confidence.

## Use

- **Command line:**

  ```sh
  python3 -m decompilai.check --orig orig.c --cand cand.c --func func0 [-n 2000] [--seed 1] \
      [--prelude decompilai/runtime/ghidra_prelude.h] [--corpus-seconds 20]
  ```

  `--prelude` force-includes a header into the candidate. The bundled
  `ghidra_prelude.h` defines the types that Ghidra's pseudo-C uses
  (`undefined4`, `uint`, ...).
- **Python:**

  ```python
  from decompilai.check import check
  result = check(orig_src, cand_src, func="func0", n=1000, corpus_seconds=20)
  print(result["verdict"])
  ```

See [docs/USAGE.md](docs/USAGE.md) for:
- all options;
- the result fields;
- the cheaper settings used as a training reward;
- the batch reward server;
- the HumanEval-Decompile evaluation.

## Tests

```sh
docker build -t decompilai .
docker run --rm --network none decompilai python3 -m unittest discover -s /opt/decompilai/tests -v
```

## Responsible use

This tool is meant for:
- recovering source of your own or legacy software;
- malware analysis and security auditing;
- interoperability;
- research on decompilers.

Do not use it to defeat software licensing, DRM or other access controls, or
on code you are not allowed to analyse.

## Licence

Apache License 2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
