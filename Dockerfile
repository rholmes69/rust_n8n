# ---- build ----
FROM rust:1-bookworm AS build
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
COPY web ./web
COPY templates ./templates
RUN cargo build --release --locked

# ---- runtime ----
FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates tzdata \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home /data --shell /usr/sbin/nologin n8r \
    && mkdir -p /data && chown n8r /data
COPY --from=build /src/target/release/n8r /usr/local/bin/n8r
USER n8r
ENV N8R_HOST=0.0.0.0 \
    N8R_PORT=5678 \
    N8R_DATA_DIR=/data \
    RUST_LOG=info
VOLUME ["/data"]
EXPOSE 5678
ENTRYPOINT ["/usr/local/bin/n8r"]
