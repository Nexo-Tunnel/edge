FROM rust:1-slim-bookworm AS build
RUN apt-get update \
    && apt-get install -y --no-install-recommends git ca-certificates \
    && rm -rf /var/lib/apt/lists/*
WORKDIR /src
COPY Cargo.toml Cargo.lock ./
COPY src ./src
RUN cargo build --release --locked -p nexo-edge

FROM debian:bookworm-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --uid 10001 --home-dir /var/lib/nexo --shell /usr/sbin/nologin nexo \
    && install -d -m 750 -o root -g nexo /etc/nexo
COPY --from=build /src/target/release/nexo-edge /usr/local/bin/nexo-edge
USER nexo
EXPOSE 80/tcp 443/tcp 443/udp
ENTRYPOINT ["nexo-edge", "--config", "/etc/nexo/edge.toml"]
