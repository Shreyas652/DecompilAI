# Contributing to DecompilAI

Thanks for your interest. Small, well-scoped tasks are labelled
[good first issue](https://github.com/Shreyas652/DecompilAI/labels/good%20first%20issue);
bigger ones are labelled
[help wanted](https://github.com/Shreyas652/DecompilAI/labels/help%20wanted).
Comment on an issue before you start, so two people don't work on the same thing.
For questions and ideas, use [Discussions](https://github.com/Shreyas652/DecompilAI/discussions).

## Set up and run the tests

You need Docker. The checker compiles and runs the code it is given, so run it
only in the container, with networking off (see [SECURITY.md](SECURITY.md)):

```sh
docker build -t decompilai .
docker run --rm --network none decompilai python3 -m unittest discover -s /opt/decompilai/tests -v
```

## Pull requests

- Keep one change per pull request and link its issue (`Fixes #12`).
- For a new input generator or a new kind of comparison, add a case in
  `tests/cases/` with an original and a candidate that shows the change working.
- Keep input generation deterministic for a given seed, so results can be
  reproduced.
- `no_divergence_found` must never be described as a proof of equivalence, in
  code, output or docs.
