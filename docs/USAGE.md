# Using the checker

All commands run inside the Docker image (`docker build -t decompilai .`).
The image puts the checker on `PYTHONPATH` and uses `/data` as its working
directory, so mount your files there.

```sh
docker run --rm --network none -v "$PWD:/data" decompilai python3 -m decompilai.check ...
```

The corpus cache is written to `./cache` under the working directory. To use a
read-only mount, set `VDEC_CACHE` to a writable path, for example
`-e VDEC_CACHE=/tmp/cache`.

## `check()`: the Python API

```python
from decompilai.check import check

result = check(orig_src, cand_src, func="func0", n=2000, seed=1, prelude=None,
               budget_ms=60000, corpus_seconds=0)
```

| Argument | Default | Meaning |
|---|---|---|
| `orig_src`, `cand_src` | | C source of the original and the candidate, each a complete translation unit (with its `#include`s) |
| `func` | `"func0"` | name of the function in both files |
| `n` | 2000 | number of random inputs. Inputs are numbered from the seed, so a smaller `n` runs a prefix of the same set |
| `seed` | 1 | seed for the random inputs |
| `min_valid` | 20 | fewer valid inputs than this gives `inconclusive` |
| `prelude` | None | header force-included into the candidate, e.g. `decompilai/runtime/ghidra_prelude.h` for Ghidra pseudo-C |
| `budget_ms` | 60000 | time budget for the original's runs; the candidate gets twice this |
| `use_dictionary` | True | add the original's constants (and their neighbours) to the inputs |
| `corpus_seconds` | 0 | build a libFuzzer corpus of the original for this long, or reuse a cached one |
| `corpus_max` | 0 | replay at most this many corpus inputs (0 = all) |
| `corpus_cache_only` | False | use a cached corpus if there is one, but never build one |
| `stop_on_timeout` | False | stop the candidate at its first timeout (faster rejects) |
| `details` | True | include the first diverging input and both outputs |
| `trace` | False | add every compared input with the candidate's run time and the kind of difference |

**Result fields** (all verdicts that ran):

| Field | Meaning |
|---|---|
| `verdict` | see the README |
| `inputs` | inputs run on the original |
| `valid_inputs` | inputs on which the original behaved (no crash, no UB, not too slow) |
| `compared` | valid inputs also run on the candidate |
| `original_invalid` | inputs on which the original crashed or had undefined behaviour |
| `corpus_inputs` | how many of the inputs came from the corpus |
| `signature` | the signature as the checker read it |
| `time_s` | total time, candidate compile time and candidate run time |

On `diverges` there are also:
- `diverging_inputs`: how many inputs differ;
- `divergence_kinds`: counts by kind;
- `first`, the most serious diverging input:
  - `index` and `kind`;
  - with `details`, also `input` and each side's `status`, `outputs` and `stdout_hex`.

On `no_compile`, `detail` holds the end of the compiler's error. On
`inconclusive` and `unsupported`, `reason` explains why.

**Reading `input` and `outputs`:**
- `a0`, `a1`, ... are the arguments: `i:` integer, `u:` unsigned, `f:` float, `s:` a string as hex bytes (`s:6869` is "hi"), `NULL` a null pointer.
- `RET` is the return value.
- `ARG0`, ... are the contents of pointer arguments after the call.

## Settings we use

| Use | Settings | Time per candidate |
|---|---|---|
| Evaluation ("full") | `n=1000`, `corpus_seconds=20`, `budget_ms=30000` | a few seconds, plus 20 s once per function to build the corpus |
| Training reward ("light") | `n=200`, `budget_ms=5000`, `corpus_seconds=20`, `corpus_max=100`, `corpus_cache_only=True`, `stop_on_timeout=True`, `details=False` | about 2.6 s |

The light setting needs each function's corpus built once in advance. In our
measurements it accepted 0.86–2% of outputs that the full setting rejects.

## Batch reward server (for RL training)

```sh
python3 -m decompilai.reward_server TRAIN.jsonl --unix /run/reward.sock --jobs 32 [--setting light]
```

- **Input:** `TRAIN.jsonl` has one function per line:

  ```json
  {"id": 271, "func": "name", "source": "<deps + function>", "func_def": "<the function>"}
  ```

- **Request:** `POST /score {"items": [{"id": 271, "completion": "<C code>"}, ...]}`.
- **Response:** `{"rewards": [...], "verdicts": [...]}`.
- **Rewards:** 1.0 for `no_divergence_found`, 0.1 when it compiles but diverges, 0.0 otherwise.
- **Health check:** `GET /health`.
- **Network:** bind it to a Unix socket or a private address only. It compiles
  whatever it receives (see SECURITY.md).

## HumanEval-Decompile

`decompilai.humaneval` runs the checker over HumanEval-Decompile, the benchmark from
[LLM4Decompile](https://github.com/albertan017/LLM4Decompile) (MIT licence).

1. Download `decompile-eval-executable-gcc-ghidra.json` from that repository.
2. Place it at `data/humaneval-decompile/` under the working directory.
3. Run:

```sh
python3 -m decompilai.humaneval self      # each original against itself: should never diverge
python3 -m decompilai.humaneval mutants   # injected bugs: checker against the shipped tests
python3 -m decompilai.humaneval ghidra    # Ghidra's pseudo-C against the original
python3 -m decompilai.humaneval model GEN.jsonl   # a model's outputs: {"task_id", "opt", "output"} per line
```

- `VDEC_JOBS` sets the parallelism.
- `VDEC_CORPUS_S=20` adds the fuzzer corpus.
- Results go to `results/`.

## Experimental options

These `check()` options are off by default. With them off, verdicts are unchanged.

- **`numeric_strings=True`:** when the original calls a number parser (`atof`,
  `strtol` and so on), some string inputs become numeric strings such as "2.5".
- **`bank=`, `bank_record=True`:** a per-function bank of inputs that once exposed
  a divergence. The bank is replayed before all other inputs.
- **`structs=True`, `callees=True`:** structs (lists, trees, records) and
  functions that call other functions, in source and binary mode. See
  [STRUCTS-CALLEES.md](STRUCTS-CALLEES.md).
- **`orig_binary=`, `signature=`:** check against a compiled original, either an
  ELF object or an executable, instead of its source.
  - This is not yet reliable enough to depend on. It agrees with source mode on
    99.2% of self-checks, but only on 97.9% of model outputs.
  - It supports only x86-64 ELF.
