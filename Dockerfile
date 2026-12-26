# syntax=docker/dockerfile:1

FROM rust:1.100.1-slim-bookworm AS builder
WORKDIR /src

# Build dependencies for bundled SQLite (cc) and release binary
RUN apt-get update && apt-get install -y --no-install-recommends build-essential pkg-config && rm -rf /var/lib/apt/lists/*

COPY Cargo.toml Cargo.lock LICENSE README.md ./
COPY crates ./crates

RUN cargo build --release --locked -p swarm-governor-mcp --bin governor

FROM debian:bookworm-slim AS runtime
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /var/lib/governor --shell /usr/sbin/nologin governor \
    && install -d -o governor -g governor -m 0700 /var/lib/governor

COPY --from=builder /src/target/release/governor /usr/local/bin/governor

USER governor
WORKDIR /var/lib/governor

ENV GOVERNOR_LOG_FORMAT=json \
    RUST_LOG=info

EXPOSE 8787 8788

ENTRYPOINT ["/usr/local/bin/governor"]
CMD ["serve", "--data-dir", "/var/lib/governor", "--bind", "0.0.0.0:8787", "--admin-bind", "127.0.0.1:8788"]
