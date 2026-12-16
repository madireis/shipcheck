FROM rust:1-slim AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release

FROM debian:bookworm-slim
COPY --from=builder /app/target/release/shipcheck /usr/local/bin/shipcheck
ENTRYPOINT ["shipcheck", "mcp"]
