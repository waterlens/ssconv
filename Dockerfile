FROM rust:1.88-slim AS builder

WORKDIR /build
COPY . .
RUN cargo build --release --bin ssconv

FROM debian:bookworm-slim

RUN apt-get update && \
    apt-get install -y --no-install-recommends ca-certificates && \
    rm -rf /var/lib/apt/lists/*

COPY --from=builder /build/target/release/ssconv /usr/local/bin/ssconv

ENV RUST_LOG=ssconv=info,tower_http=info
EXPOSE 7694 7695

ENTRYPOINT ["ssconv"]
CMD ["serve", "--listen", "0.0.0.0:7694", "--with-frontend", "7695"]
