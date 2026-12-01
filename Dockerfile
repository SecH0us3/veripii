# Multi-stage hardened Dockerfile (pinned base images, non-root distroless runtime)
FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN cargo build --release --locked --bin veripii

FROM gcr.io/distroless/cc-debian13:nonroot@sha256:29ee70762214fe8190cea04ef1c0a84a8365879e047ce8f911ae5a5ab2355fa2

COPY --from=builder /app/target/release/veripii /usr/local/bin/veripii

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/veripii"]
