# intermesh

A clean-room, MIT-licensed Rust bridge between **Meshtastic**, **MeshCore**, and **Nostr**, built by **TheCryptoDonkey / ForgeSworn**.

`intermesh` links completely stock Meshtastic handhelds, stock MeshCore companions, and standard NIP-17 Nostr clients from one static binary with zero MQTT broker dependencies and zero built-in default servers.

## Deployment modes

1. **Local radio bridge (Wave 1):** connect a Meshtastic radio and a MeshCore companion radio to one Raspberry Pi, Linux box, or Mac (USB serial or TCP) to bridge 1:1 DMs and private channels with no internet required.
2. **Solo Radio to Nostr (Wave 2):** attach one radio at home and message it from any NIP-17 Nostr app on your phone using a dedicated `nsec-tree` persona key.
3. **Cross-country Mesh to Mesh over Nostr (Wave 2):** run `intermesh` on two hosts in different countries; the long hop travels as NIP-44 encrypted, NIP-17 gift-wrapped Nostr DMs (`npub` to `npub`).

## Current status and verification scope

- **Implemented and verified against scripted TCP fake radios, an in-process NIP-01 relay, and physical LoRa radio hardware:**
  - Clean-room Meshtastic protobuf wire codecs and `0x94 0xC3` stream framing (`intermesh-core`).
  - MeshCore companion v1/v3 binary framing and codecs aligned with firmware `companion-v1.19.0` (`intermesh-core`).
  - `nsec-tree` v1.5.1 deterministic sub-identity derivation, NIP-78 linkage proofs, NIP-44 v2 encryption, NIP-17 gift wraps, and NIP-65 relay parsing (`intermesh-nostr`).
  - Async `tokio` serial/TCP connectors, rolling EU 868 airtime ledger, atomic owner-only state persistence (`0600`), `intermesh check` preflight diagnostics, and `keygen`/`derive` CLI subcommands (`intermesh`).
  - Physical bench verification: bidirectional over-the-air `EU_868 LongFast` RF DM bridging on Meshtastic (`2.7.26.54e0d8d`), live MeshCore `companion-v1.19.0` (`Heltec V4 OLED`) USB handshake, RF transmit, and persisted restart deduplication across two hosts over NIP-17/44.
- **Pending:** over-the-air MeshCore peer RF reception (awaits a second physical MeshCore radio).

## Quickstart

```sh
cargo build --release --locked
./target/release/intermesh --help
./target/release/intermesh check --config examples/local-mt-mc.toml
./target/release/intermesh run --config examples/local-mt-mc.toml
```

See [docs/SETUP-GUIDE.md](docs/SETUP-GUIDE.md), [llms.txt](llms.txt), [llms-full.txt](llms-full.txt), [examples/local-mt-mc.toml](examples/local-mt-mc.toml), [examples/cross-country-nostr.toml](examples/cross-country-nostr.toml), and [examples/meshcore-nostr.toml](examples/meshcore-nostr.toml) for configuration, AI/operator references, and service units (`deploy/`).

## CLI commands

- `intermesh run --config <config.toml>` — run the bridge daemon with persistent dedup and airtime state.
- `intermesh check --config <config.toml>` — validate config, file permissions, serial devices, radio handshakes, and Nostr relay connections.
- `intermesh keygen [--out <file>] [--print-nsec]` — generate a fresh secp256k1 Nostr keypair.
- `intermesh derive --persona <name> [--index <n>] (--nsec-file <file> | --nsec-env <VAR>) [--out <file>] [--print-proof]` — derive an `nsec-tree` persona key and optional signed kind `30078` linkage proof.

## Build and test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
```

Upstream protocol references (`meshcore-dev/MeshCore` MIT and `meshtastic/protobufs` GPL-3.0 reference-only) are tracked in [protocol-pins.toml](protocol-pins.toml) via [scripts/check-protocol-pins.sh](scripts/check-protocol-pins.sh). `intermesh` never copies or generates code from GPL-3.0 definitions and depends only on MIT / Apache-2.0 crates.

## Licence

MIT — see [LICENSE](LICENSE). Value-for-value support links are in [.github/FUNDING.yml](.github/FUNDING.yml).
