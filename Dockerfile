FROM lukemathwalker/cargo-chef:latest-rust-1-trixie AS chef
WORKDIR /app
# The toolchain pinned by rust-toolchain.toml, for cook and build alike
COPY rust-toolchain.toml .
RUN rustup toolchain install

FROM chef AS planner
COPY . .
RUN cargo chef prepare --recipe-path recipe.json

FROM chef AS builder
COPY --from=planner /app/recipe.json recipe.json
RUN cargo chef cook --release --recipe-path recipe.json
COPY . .
RUN cargo build --release --bin nxthdr

FROM debian:trixie-slim AS runtime
RUN apt-get update \
    && apt-get install -y ca-certificates \
    && update-ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY --from=builder /app/target/release/nxthdr /app/nxthdr

ENTRYPOINT [ "/app/nxthdr" ]
