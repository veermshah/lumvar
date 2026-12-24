FROM rust:1-slim-bookworm AS builder
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY crates ./crates
COPY docs/agent-guide.md ./docs/agent-guide.md
RUN cargo build --release --locked -p lumvar-cli

FROM debian:bookworm-slim
RUN useradd --system --uid 10001 --no-create-home lumvar && \
    apt-get update && apt-get install -y --no-install-recommends ca-certificates curl && \
    rm -rf /var/lib/apt/lists/*
COPY --from=builder /src/target/release/lumvar /usr/local/bin/lumvar
USER lumvar
EXPOSE 8080
HEALTHCHECK --interval=30s --timeout=5s --start-period=5s --retries=3 \
  CMD curl -fsS http://127.0.0.1:8080/health || exit 1
ENTRYPOINT ["lumvar", "mcp", "--http", "0.0.0.0:8080"]
