# Security

The checker **compiles and runs the code it is given**: both the original
function and the candidate. Treat every candidate as untrusted, especially
output from a language model.

- Run it inside the provided Docker image, with `--network none`. Each input
  already runs in a forked child with a timeout, and the candidate is built
  with AddressSanitizer, but that is not a sandbox.
- Mount only the directory with the files to check.
- The reward server (`python3 -m decompilai.reward_server`) compiles code that
  arrives over HTTP or a Unix socket. Never expose it to a public network:
  bind it to a Unix socket or a private address only.

To report a security problem in the checker itself, open a private security
advisory on the GitHub repository rather than a public issue.
