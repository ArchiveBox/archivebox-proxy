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
# uv and its managed Python must both use the builder's configured CA bundle.
RUN --mount=type=cache,target=/build/target --mount=type=cache,target=/usr/local/cargo/registry --mount=type=cache,target=/root/.cache \
    touch src/archivebox_proxy/engine/main.rs && \
    SSL_CERT_FILE=/etc/ssl/certs/ca-certificates.crt uv run --no-project --python 3.13 python bin/build_engine.py --locked --release && \
    cp target/release/archivebox-proxy-engine /usr/local/bin/archivebox-proxy

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates libgcc-s1 libstdc++6 && rm -rf /var/lib/apt/lists/*
COPY --from=build /usr/local/bin/archivebox-proxy /usr/local/bin/archivebox-proxy
COPY LICENSE src/archivebox_proxy/engine/patches/Proxelar.LICENSE-MIT /usr/share/licenses/archivebox-proxy/
ENTRYPOINT ["archivebox-proxy"]
CMD ["--http", "--bind", "0.0.0.0", "--data", "/data", "--no-record", "--no-replay"]
