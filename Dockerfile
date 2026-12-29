FROM rust:1.94-bookworm AS builder

WORKDIR /src
COPY Cargo.toml Cargo.lock README.md ./
COPY crates ./crates
RUN cargo build --workspace --release --locked

FROM debian:bookworm-slim

RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/* \
    && useradd --system --user-group --groups dialout --no-create-home intermesh \
    && mkdir -p /etc/intermesh /var/lib/intermesh \
    && chown -R intermesh:intermesh /etc/intermesh /var/lib/intermesh \
    && chmod 0700 /etc/intermesh /var/lib/intermesh

COPY --from=builder /src/target/release/intermesh /usr/local/bin/intermesh
COPY LICENSE THIRD_PARTY_NOTICES.md /usr/share/doc/intermesh/

USER intermesh
WORKDIR /var/lib/intermesh
ENTRYPOINT ["/usr/local/bin/intermesh"]
CMD ["--help"]
