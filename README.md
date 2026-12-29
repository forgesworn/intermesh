# intermesh

[![CI](https://github.com/forgesworn/intermesh/actions/workflows/ci.yml/badge.svg)](https://github.com/forgesworn/intermesh/actions/workflows/ci.yml)
[![Release](https://img.shields.io/github/v/release/forgesworn/intermesh)](https://github.com/forgesworn/intermesh/releases)
[![Crates.io](https://img.shields.io/crates/v/intermesh)](https://crates.io/crates/intermesh)
[![Licence: MIT](https://img.shields.io/badge/Licence-MIT-blue.svg)](LICENSE)
[![GitHub Sponsors](https://img.shields.io/github/sponsors/TheCryptoDonkey?logo=githubsponsors&color=ea4aaa&label=Sponsor)](https://github.com/sponsors/TheCryptoDonkey)
[![Nostr](https://img.shields.io/badge/Nostr-Zap%20me-purple)](https://primal.net/p/npub1mgvlrnf5hm9yf0n5mf9nqmvarhvxkc6remu5ec3vf8r0txqkuk7su0e7q2)

A clean-room, MIT-licensed Rust bridge connecting **Meshtastic**, **MeshCore**, **Nostr**, and **KithMoot**, built by **TheCryptoDonkey** under **ForgeSworn**.

**Nostr:** [`npub1mgvlrnf5hm9yf0n5mf9nqmvarhvxkc6remu5ec3vf8r0txqkuk7su0e7q2`](https://njump.me/npub1mgvlrnf5hm9yf0n5mf9nqmvarhvxkc6remu5ec3vf8r0txqkuk7su0e7q2)

`intermesh` links stock Meshtastic handhelds, stock MeshCore companions, standard NIP-17 Nostr clients, private **Wok** relays (`NIP-42`), and **KithMoot** private rooms from one static binary (`tokio`) with zero MQTT brokers and zero hard-coded default servers.

## Features

- **Offline single-host LoRa bridge (`[meshtastic]` + `[meshcore]`):** attach one Meshtastic radio and one MeshCore companion radio to a Raspberry Pi, Linux box, or Mac (USB serial or TCP) to bridge 1:1 DMs, multi-contact `@alias` routes (`[[contacts]]`), and private channels with no internet required.
- **Opt-in Meshtastic position & telemetry forwarding:** optionally forward compact battery, voltage, environment sensor readings, and precision-capped GPS fixes (`forward_position = false`, `position_precision_decimals = 2`, `forward_telemetry = false` by default for OPSEC).
- **Cross-country Nostr DM backhaul (`NIP-17` / `NIP-44` v2 / `NIP-65`):** connect distant local meshes over user-chosen `wss://` relays with gift-wrapped, sealed, end-to-end encrypted direct messages.
- **Compartmentalised cryptographic identity (`nsec-tree` Protocol v1.2):** keep your root `nsec` offline and derive bridge persona or `rendezvous` keys (`derive_rendezvous`, `derive_from_identity`, compatible with `v1.6.0` stable and `v1.7.0-alpha.2` frozen vectors) with optional signed `kind:30078` (`NIP-78`) linkage proofs (`intermesh derive`).
- **ForgeSworn ecosystem native:** bridges **KithMoot** encrypted room chat (`kithmoot-agent --brain stdio`, clean `leave` on shutdown, Keeper `--nudge` alerts) and authenticates cleanly to private **Wok** relays via opt-in `NIP-42` `AUTH` (`allow_nip42_auth = true`).
- **Clean-room MIT wire codecs:** native Meshtastic `0x94 0xC3` framing (`v2.8.4` wire reference) and MeshCore v1/v3 binary framing (`companion-v1.19.0`) with zero GPL-3.0 code, zero generated protobuf bindings, and zero `unsafe` outside a single documented `termios`/`ioctl` serial block.
- **EU 868 duty-cycle and loop protection:** rolling hourly airtime ledger (`airtime_cap_ms_per_hour`), TTL + bounded deduplication persisted atomically to owner-only (`0600`) storage, per-source/global rate limits, `SIGTERM`/`SIGINT` state flush, WebSocket keepalive, and dynamic MeshCore contact refresh.
- **Operator diagnostics and machine JSON:** `ports`, `probe`, `check --verbose`, `status`, `init`, `keygen`, and `derive` all support `--json` for scripting and unattended monitoring.
- **Verified distribution and supply chain:** 4-platform Linux/macOS release tarballs plus `.deb` packages (`amd64` / `arm64`) with `SHA256SUMS.txt` and GitHub build provenance attestations (`gh attestation verify`), plus CI enforcement via `cargo audit` and `cargo deny`.

## How `intermesh` compares

| Project | Networks | Cross-internet backbone | Identity model | Testing & supply chain | Licence |
|---|---|---|---|---|---|
| **intermesh** | **Meshtastic + MeshCore + Nostr + KithMoot** | User-chosen Nostr `wss://` / Wok NIP-42 (zero MQTT) | Deterministic `nsec-tree` (`npub`) + `NIP-78` proofs, `@alias` routing | 38 workspace + 4 doc tests, live LoRa proof, `cargo audit`, `cargo deny`, `.deb` + SLSA tarballs | **MIT** |
| **RelayFabric** | Reticulum/LXMF, Signal, Meshtastic, MeshCore, Nostr, Bitchat | Multi-process IPC + MQTT (uses MQTT for Meshtastic) | Gateway identity / sealed routing | Packaged `.deb`, web UI, cosign | Apache-2.0 |
| **Akita (AMMB)** | Meshtastic + MeshCore | None (local USB only) / MQTT | Text prefix | Unit/integration tests | GPL-3.0 |
| **hoplink** | Meshtastic + MeshCore + Discord | Discord webhooks | Display name | Hardware-tested suite | Unspecified |
| **MESH-API** | Meshtastic + MeshCore + AI bots | Discord / Telegram / MQTT brokers | Node IDs | Limited automated coverage | GPL-3.0 |
| **noshtastic** | Meshtastic + Nostr | None (offline LoRa negentropy sync) | Raw `npub` (note focus) | Minimal | GPL-3.0 |
| **roadbeacon** | MeshCore + Nostr (road events) | Nostr relays | `npub` | Single-purpose app | Unlicense |

Choose `intermesh` when you want a permissive MIT static binary that keeps both radios completely stock, bridges local RF offline **or** spans continents over encrypted `NIP-17` Nostr DMs without MQTT, protects your root identity with `nsec-tree`, and connects directly to `KithMoot` and `Wok`.

## Quick start (5 steps)

```sh
# 1. Install the attested binary into ~/.local/bin (Linux or macOS), Debian .deb, or crates.io
curl -fsSL https://raw.githubusercontent.com/forgesworn/intermesh/main/scripts/install.sh | sh
# or: cargo install intermesh --locked
# or on Debian/Ubuntu/Raspberry Pi: sudo dpkg -i intermesh_<version>_<amd64|arm64>.deb

# 2. Discover attached USB radios without opening serial ports
intermesh ports

# 3. Generate an owner-only (0600) offline local config
intermesh init --mode local --out ~/.config/intermesh/local.toml \
  --mt-serial /dev/cu.usbserial-0001 \
  --mc-serial /dev/cu.usbmodem101

# 4. Edit [[direct_routes]] / [[channel_routes]] in ~/.config/intermesh/local.toml, then verify
intermesh check --config ~/.config/intermesh/local.toml --verbose

# 5. Start the daemon (Ctrl+C or SIGTERM flushes dedup and airtime state cleanly)
intermesh run --config ~/.config/intermesh/local.toml
```

See [docs/SETUP-GUIDE.md](docs/SETUP-GUIDE.md) for full hardware setup (Linux `/dev/serial/by-id/`, macOS `/dev/cu.*`, Heltec V4 `tx_power` notes, systemd/launchd services), [docs/FORGESWORN-ECOSYSTEM.md](docs/FORGESWORN-ECOSYSTEM.md) for KithMoot/Wok/`nsec-tree` guides, [llms.txt](llms.txt) / [llms-full.txt](llms-full.txt) for agent references, and ready-to-edit configs in [examples/](examples/).

## Deployment modes

1. **Local radio bridge (offline):** connect one Meshtastic radio and one MeshCore companion radio to a single Mac, Raspberry Pi, or Linux host to bridge 1:1 DMs and private channels with no internet required.
2. **Solo Radio to Nostr:** attach one radio at home and message it from any NIP-17 Nostr client on your phone using a derived `nsec-tree` persona key (including private `Wok` relays via `allow_nip42_auth = true`).
3. **Cross-country Mesh to Mesh over Nostr:** run `intermesh` on two hosts in different locations; the internet hop travels as NIP-44 encrypted, NIP-17 gift-wrapped Nostr DMs (`npub` to `npub`).
4. **KithMoot Room to LoRa (`[kithmoot]`):** attach `kithmoot-agent --brain stdio` to bridge private KithMoot room chat and channels with local Meshtastic or MeshCore radios.

## CLI commands

| Command | Purpose |
|---|---|
| `intermesh run --config <path>` | Run the bridge daemon (`SIGINT`/`SIGTERM` clean flush) |
| `intermesh check --config <path> [--verbose] [--json]` | Validate config, `0600` permissions, handshakes, `max_channels`, MeshCore contacts, relays, and KithMoot setup |
| `intermesh status --config <path> [--json]` | Inspect deduplication counts and rolling EU 868 airtime usage read-only |
| `intermesh ports [--json]` | List candidate USB serial ports safely without opening devices |
| `intermesh probe (--meshtastic <target> \| --meshcore <target>) [--json]` | Probe one serial or TCP radio directly for firmware, RF parameters, and peer roster |
| `intermesh init --mode <local\|solo-mt\|solo-mc\|cross-country> --out <path> [--force]` | Scaffold an owner-only (`0600`) configuration file |
| `intermesh keygen [--out <file>] [--print-nsec] [--json]` | Generate a fresh secp256k1 Nostr keypair |
| `intermesh derive --persona <name> [--index <n>] (--nsec-file <file> \| --nsec-env <VAR>) [--out <file>] [--print-proof] [--json]` | Derive an `nsec-tree` persona key and optional signed `kind:30078` linkage proof |

## Current verification scope

- **Automated workspace & security checks:** `38` workspace tests (`13` core vector, `2` core robustness fuzz tests, `7` Nostr/identity tests, `15` E2E tests, `1` config unit test) and `4` doc-tests pass on Linux and macOS CI alongside `cargo audit` (0 advisories) and `cargo deny check`.
- **Offline Mode 1 4-radio bidirectional RF bench pass (verified on physical radios):** live end-to-end LoRa RF bridging across two physical Meshtastic radios (peer <-> bridge on `EU_868 LongFast` `869.525 MHz`) and two physical MeshCore `Heltec V4 OLED` (`v1.19.0`) radios (bridge <-> peer on `EU/UK Narrow` `869.618 MHz`) with zero Nostr and zero internet: `[[contacts]]` bidirectional `@alias` routing (`SNR +12.5 dB` MT -> MC with `trip_ms=1148`; `SNR +6.0 dB / RSSI -27 dBm` MC -> MT), opt-in `PORT_TELEMETRY_APP` (`bat=84% 4.08V`, `SNR +12.25 dB`, `trip_ms=1280`), synthetic 2-decimal `PORT_POSITION_APP` (`51.51,-0.13 alt=42m`, `SNR +11.75 dB`, `trip_ms=1148`), live `intermesh check` `[[contacts]]` validation, persisted dedup/airtime in `status --json`, and clean `SIGTERM` flush.
- **Debian `.deb` & cross-platform verification:** Linux `amd64` and `arm64` `.deb` packages and tarballs are built against Debian 12 Bookworm (`glibc 2.36`) and smoke-tested with `dpkg -i` across Debian 12 Bookworm and Debian 13 Trixie containers.
- **Cross-host NIP-17 RF bench pass:** live bidirectional `EU_868 LongFast` LoRa DM bridging across two hosts over Nostr NIP-17/44 plus persisted restart deduplication.

## Build, test, and supply-chain checks

```sh
cargo build --release --locked
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace --locked
cargo test --doc --locked
cargo audit
cargo deny check advisories licenses bans sources
./scripts/check-licences.sh
./scripts/check-protocol-pins.sh --strict
```

Upstream protocol references (`meshcore-dev/MeshCore` MIT and `meshtastic/protobufs` GPL-3.0 reference-only) are tracked in [protocol-pins.toml](protocol-pins.toml). `intermesh` contains zero GPL-3.0 code or generated bindings and depends strictly on verified permissive crates listed in [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md). See [SECURITY.md](SECURITY.md) to report security issues privately.

## Support development

If `intermesh` saves you time or bridges an off-grid network you rely on, value-for-value support is welcome via any of the channels in [.github/FUNDING.yml](.github/FUNDING.yml):

- **GitHub Sponsors:** [TheCryptoDonkey](https://github.com/sponsors/TheCryptoDonkey)
- **Ko-fi:** [brays](https://ko-fi.com/brays)
- **Geyser:** [ForgeSworn](https://geyser.fund/project/forgesworn)
- **Lightning:** `profusemeat89@walletofsatoshi.com`
- **Nostr zaps:** `npub1mgvlrnf5hm9yf0n5mf9nqmvarhvxkc6remu5ec3vf8r0txqkuk7su0e7q2`

## Licence

MIT License. Copyright (c) 2026 **TheCryptoDonkey**, published under **ForgeSworn**. See [LICENSE](LICENSE) and [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).
