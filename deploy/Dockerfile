FROM rust:1.89-slim AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY contracts ./contracts
RUN cargo build --locked --release --bin irongraph-server

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y ca-certificates && rm -rf /var/lib/apt/lists/*
WORKDIR /app
COPY --from=builder /build/target/release/irongraph-server /usr/local/bin/irongraph-server
COPY contracts /app/contracts
EXPOSE 8080
ENTRYPOINT ["irongraph-server"]
CMD ["serve"]
