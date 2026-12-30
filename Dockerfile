# Multi-stage hardened Dockerfile (static musl binary, distroless/static non-root runtime)
# Note: distroless runtime contains no git or shell; intended for `scan fs` and `stdin` piping.
FROM rust:1.100.1-alpine@sha256:1906bb6dd3d6de828a5b0707f06fb35c1f1de4e79c3bceb0193df54e7caa6d32 AS builder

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
