FROM rust:1.88-bookworm AS builder
WORKDIR /app
COPY Cargo.toml ./
COPY src ./src
RUN cargo build --release --locked || cargo build --release

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /app/target/release/fair-mahjong-relay /usr/local/bin/fair-mahjong-relay
ENV RELAY_BIND_ADDR=0.0.0.0:8098
EXPOSE 8098
ENTRYPOINT ["/usr/local/bin/fair-mahjong-relay"]
