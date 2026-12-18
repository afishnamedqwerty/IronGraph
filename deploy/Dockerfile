FROM rust:1.89-slim AS builder
WORKDIR /build
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY gatehouse/Cargo.toml gatehouse/Cargo.lock ./gatehouse/
COPY gatehouse/src ./gatehouse/src
COPY contracts ./contracts
RUN cargo build --locked --release --bin irongraph-server \
 && cargo build --locked --release --manifest-path gatehouse/Cargo.toml --bin ig-receiver

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
 && rm -rf /var/lib/apt/lists/* \
 && useradd -r -u 10001 -s /usr/sbin/nologin irongraph
WORKDIR /app
COPY --from=builder /build/target/release/irongraph-server /usr/local/bin/irongraph-server
COPY --from=builder /build/gatehouse/target/release/ig-receiver /usr/local/bin/ig-receiver
COPY contracts /app/contracts
RUN chown -R irongraph:irongraph /app
USER irongraph
EXPOSE 8080 8081
ENTRYPOINT ["irongraph-server"]
CMD ["serve"]
