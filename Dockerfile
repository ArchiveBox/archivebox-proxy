# syntax=docker/dockerfile:1
FROM ghcr.io/astral-sh/uv:0.11.29 AS uv
FROM rust:bookworm AS build
COPY --from=uv /uv /uvx /usr/local/bin/
RUN apt-get update && apt-get install -y --no-install-recommends clang cmake libclang-dev pkg-config && rm -rf /var/lib/apt/lists/*
WORKDIR /build
COPY src ./src
COPY bin ./bin
COPY pyproject.toml uv.lock LICENSE README.md ./
# COPY preserves source timestamps. A shared Cargo target may contain a newer
# binary built from different contents; refresh this crate before reuse.
RUN --mount=type=cache,target=/build/target --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/root/.cache \
    touch src/archivebox_proxy/engine/main.rs && \
    uv run --no-project --python 3.13 python bin/build_engine.py --locked --release && \
    uv run --no-project --python 3.13 python bin/build_wheel.py --engine /build/target/release/archivebox-proxy-engine --out-dir /wheels && \
    uv export --locked --no-dev --no-emit-project --output-file /wheels/constraints.txt

FROM python:3.13-slim-bookworm
COPY --from=uv /uv /usr/local/bin/uv
RUN --mount=type=bind,from=build,source=/wheels,target=/wheels \
    uv venv /opt/proxy && uv pip install --python /opt/proxy/bin/python --no-cache --constraints /wheels/constraints.txt /wheels/*.whl
ENV PATH=/opt/proxy/bin:$PATH
ENTRYPOINT ["archivebox-proxy"]
CMD ["--http", "--bind", "0.0.0.0", "--data", "/data", "--no-record", "--no-replay"]
