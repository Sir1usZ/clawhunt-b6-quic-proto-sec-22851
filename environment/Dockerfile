FROM ubuntu:24.04

ENV DEBIAN_FRONTEND=noninteractive

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    cmake \
    git \
    python3 \
    python3-pytest \
    ca-certificates \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /workspace
COPY include ./include
COPY src ./src
COPY tests_c/test_functional.c ./tests_c/test_functional.c
COPY CMakeLists.txt ./CMakeLists.txt

RUN git init && \
    git config user.name "Harbor Baseline" && \
    git config user.email "baseline@example.invalid" && \
    git add -A && \
    git commit -m "baseline: vulnerable quic-proto-sec"

CMD ["bash"]
