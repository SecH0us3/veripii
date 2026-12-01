# Multi-stage hardened Dockerfile (pinned base images, non-root distroless runtime)
FROM rust:1.100.1-slim-bookworm@sha256:e7e97f5b70b6b2ddad4aa07a235d2cf56863618ea254483aebf9e93fbac6f3bc AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --release --locked --bin veripii

FROM gcr.io/distroless/cc-debian12:nonroot@sha256:9dac0a79194e45a7da0158a9c6da57b217585af0786db3845d1f0ec1a0dd182f

COPY --from=builder /app/target/release/veripii /usr/local/bin/veripii

USER nonroot:nonroot
ENTRYPOINT ["/usr/local/bin/veripii"]
