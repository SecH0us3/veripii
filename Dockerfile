# Multi-stage hardened Dockerfile (static musl binary, distroless/static non-root runtime)
FROM rust:1.100.1-slim-trixie@sha256:391b75c3f92c9be38199a8c5b93a4e05394f1b33e288aac99f327706f918a578 AS builder

WORKDIR /app
COPY Cargo.toml Cargo.lock rust-toolchain.toml ./
COPY crates ./crates

RUN TARGET="$(uname -m)-unknown-linux-musl" \
    && rustup target add "${TARGET}" \
    && RUSTFLAGS="-C target-feature=+crt-static" cargo build --release --locked --target "${TARGET}" --bin veripii \
    && cp "target/${TARGET}/release/veripii" /usr/local/bin/veripii

FROM gcr.io/distroless/static-debian13:nonroot@sha256:8ce6dd87e9823c5b48dcfb2c8604714ccb351ce59607327bcc4957448da279b5

COPY --from=builder /usr/local/bin/veripii /usr/local/bin/veripii

USER 65532:65532
ENTRYPOINT ["/usr/local/bin/veripii"]
