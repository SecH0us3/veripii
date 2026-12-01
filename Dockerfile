# Multi-stage hardened Dockerfile (pinned base images, non-root distroless runtime)
FROM rust:1.100.1-slim-bookworm AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --release --locked --bin veripii

FROM gcr.io/distroless/cc-debian12:nonroot

COPY --from=builder /app/target/release/veripii /usr/local/bin/veripii

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/veripii"]
