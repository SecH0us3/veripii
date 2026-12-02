# Multi-stage hardened Dockerfile (static musl binary, distroless/static non-root runtime)
# Note: distroless runtime contains no git or shell; intended for `scan fs` and `stdin` piping.
FROM rust:1.100.1-alpine@sha256:18f976945a72e7862f00f6aa3b3c96e4abb0db4316dbb098498b0eb1b936c915 AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN TARGET="$(uname -m)-unknown-linux-musl" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "${TARGET}" --bin veripii \
    && cp "target/${TARGET}/release/veripii" /usr/local/bin/veripii

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=builder /usr/local/bin/veripii /usr/local/bin/veripii

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/veripii"]
