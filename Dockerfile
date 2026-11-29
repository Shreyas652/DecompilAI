# The checker compiles and runs untrusted code. Run this image with
# --network none, and only on code you are allowed to analyse.
FROM ubuntu:24.04
RUN apt-get update \
 && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends \
      clang llvm libclang-rt-18-dev gcc libc6-dev python3 ca-certificates \
 && rm -rf /var/lib/apt/lists/*
COPY decompilai /opt/decompilai/decompilai
COPY tests /opt/decompilai/tests
ENV PYTHONPATH=/opt/decompilai
WORKDIR /data
CMD ["python3", "-m", "decompilai.check", "--help"]
