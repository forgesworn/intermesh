# intermesh

A clean-room, MIT-licensed Rust bridge between **Meshtastic**, **MeshCore**, **Nostr**, and **KithMoot**, built by **TheCryptoDonkey / ForgeSworn**.

`intermesh` links completely stock Meshtastic handhelds, stock MeshCore companions, standard NIP-17 Nostr clients, private **Wok** relays (`NIP-42`), and **KithMoot** private rooms from one static binary with zero MQTT broker dependencies and zero built-in default servers.

## Deployment modes

1. **Local radio bridge (offline):** connect a Meshtastic radio and a MeshCore companion radio to one Raspberry Pi, Linux box, or Mac (USB serial or TCP) to bridge 1:1 DMs and private channels with no internet required.
2. **Solo Radio to Nostr:** attach one radio at home and message it from any NIP-17 Nostr app on your phone using a dedicated `nsec-tree` persona key (including private `Wok` relays via `allow_nip42_auth = true`).
3. **Cross-country Mesh to Mesh over Nostr:** run `intermesh` on two hosts in different countries; the long hop travels as NIP-44 encrypted, NIP-17 gift-wrapped Nostr DMs (`npub` to `npub`).
4. **KithMoot Room to LoRa (`[kithmoot]`):** attach `kithmoot-agent --brain stdio` to bridge private KithMoot room chat and channels with local Meshtastic or MeshCore radios.

## Current status and verification scope

- **Implemented and verified against scripted TCP fake radios, in-process NIP-01/NIP-42 relays, mocked `kithmoot-agent` stdio sessions, and physical LoRa radio hardware:**
  - Clean-room Meshtastic protobuf wire codecs (`v2.8.4` reference-only) and `0x94 0xC3` stream framing (`intermesh-core`).
  - MeshCore companion v1/v3 binary framing and push/query codecs aligned with firmware `companion-v1.19.0` (`intermesh-core`).
  - `nsec-tree` v1.5.1 deterministic sub-identity derivation, NIP-78 linkage proofs, NIP-42 `AUTH`, NIP-44 v2 encryption, NIP-17 gift wraps, and NIP-65 relay parsing (`intermesh-nostr`).
  - Async `tokio` serial/TCP/KithMoot connectors, Nostr WebSocket Ping/Pong keepalive, `SIGTERM`/`SIGINT` state flush, rolling EU 868 airtime ledger, atomic owner-only persistence (`0600`), and preflight/diagnostic CLI (`intermesh`).
  - Physical bench verification (`v0.2.0`):
    - **Offline Mode 1 single-host RF pass (no Nostr, no internet):** `host-a` `!11223344` -> over-the-air `EU_868 LongFast` LoRa DM -> `host-b` `!55667788` -> offline `intermesh` daemon -> `host-b` `intermesh-mc` (`Heltec V4 OLED`, `v1.19.0`) RF TX (`packets_tx` incremented, `status --json` dedup/airtime recorded, `SIGTERM` clean flush).
    - **Cross-host NIP-17 RF pass:** live 3-radio bidirectional `EU_868 LongFast` LoRa DM bridging across two Macs over Nostr NIP-17/44 plus persisted restart deduplication.
- **Pending:** over-the-air MeshCore peer RF reception (awaits a second physical MeshCore radio).

## Install or build

Download pre-built Linux (`x86_64`, `aarch64`) or macOS (`arm64`, `x86_64`) binaries with SHA-256 verification and GitHub build provenance attestations from [GitHub Releases](https://github.com/forgesworn/intermesh/releases):

```sh
curl -fsSL https://raw.githubusercontent.com/forgesworn/intermesh/main/scripts/install.sh | sh
```

Or build from source (Rust 1.94+) or run via `Dockerfile`:

```sh
cargo build --release --locked
./target/release/intermesh --help
./target/release/intermesh ports
./target/release/intermesh check --config examples/local-mt-mc.toml
./target/release/intermesh run --config examples/local-mt-mc.toml
```

See [docs/SETUP-GUIDE.md](docs/SETUP-GUIDE.md), [docs/FORGESWORN-ECOSYSTEM.md](docs/FORGESWORN-ECOSYSTEM.md), [llms.txt](llms.txt), [llms-full.txt](llms-full.txt), and example configs in [examples/](examples/) (`local-mt-mc.toml`, `cross-country-nostr.toml`, `meshcore-nostr.toml`, `kithmoot-room-bridge.toml`, `wok-private-relay.toml`).

## CLI commands

- `intermesh run --config <config.toml>` — run the bridge daemon (`SIGINT`/`SIGTERM` clean flush).
- `intermesh check --config <config.toml> [--verbose] [--json]` — validate config, permissions, handshakes, `max_channels`, MeshCore contacts, relays, and KithMoot setup.
- `intermesh status --config <config.toml> [--json]` — inspect deduplication counts and rolling EU 868 airtime usage read-only.
- `intermesh ports [--json]` — list candidate USB serial ports safely without opening devices.
- `intermesh probe (--meshtastic <serial|host> | --meshcore <serial|host>) [--json]` — probe one attached radio directly and inspect its firmware, RF config, and peer roster.
- `intermesh init --mode <local|solo-mt|solo-mc|cross-country> --out <path> [--force]` — scaffold an owner-only (`0600`) configuration file.
- `intermesh keygen [--out <file>] [--print-nsec] [--json]` — generate a fresh secp256k1 Nostr keypair.
- `intermesh derive --persona <name> [--index <n>] (--nsec-file <file> | --nsec-env <VAR>) [--out <file>] [--print-proof] [--json]` — derive an `nsec-tree` persona key and optional signed kind `30078` linkage proof.

## Build, test, and supply-chain checks

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo test --doc --locked
./scripts/check-licences.sh
./scripts/check-protocol-pins.sh --strict
```

Upstream protocol references (`meshcore-dev/MeshCore` MIT and `meshtastic/protobufs` GPL-3.0 reference-only) are tracked in [protocol-pins.toml](protocol-pins.toml). `intermesh` never copies or generates code from GPL-3.0 definitions and ships only permissive dependencies (see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) and [SECURITY.md](SECURITY.md)).

## Licence

MIT — see [LICENSE](LICENSE). Value-for-value support links are in [.github/FUNDING.yml](.github/FUNDING.yml).
