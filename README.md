# intermesh

A clean-room, MIT-licensed Rust bridge between **Meshtastic**, **MeshCore**, and **Nostr**.

> **Status: early development (Phase 2 complete).**
> `intermesh-core` provides the canonical message model, UTF-8 text chunking, clean-room Meshtastic and MeshCore stream framing and wire codecs, Nostr `npub` handling, and pure stateless translators with golden binary test vectors. Radio serial/TCP connectors, Nostr relay I/O, and the daemon router are scheduled for Phases 3–5; the `intermesh` CLI is currently a stub.

## Design goals

- **Two deployment shapes, one daemon:**
  - **Local bridge:** connect a Meshtastic radio and a MeshCore radio to one host (no internet required).
  - **Cross-country over Nostr:** relay 1:1 DMs between local LoRa meshes as NIP-17/NIP-44 encrypted Nostr direct messages (`npub` to `npub`), with standard Nostr clients as first-class endpoints.
- **Zero default servers or contacts:** no built-in Nostr relays, telemetry, analytics, or MQTT broker dependencies. Every relay URL and device path is configured explicitly by the operator.
- **Clean-room wire codecs:** Meshtastic protobuf wire fields and MeshCore companion frames are hand-encoded in safe Rust (`#![forbid(unsafe_code)]`) without copying or generating code from GPL-3.0 definitions.

## Workspace layout

- `crates/intermesh-core` — hardware-free protocol model, wire codecs, chunking, and pure translators.
- `crates/intermesh` — CLI daemon binary (stub until Phases 3–5).
- `protocol-pins.toml` and `scripts/check-protocol-pins.sh` — pinned upstream reference tags and drift check script.

## Build and test

```sh
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

Example config shape planned for Phase 5 (illustrative placeholders only):

```toml
[nostr]
relays = ["wss://relay.example.org"]
```

## Licence

MIT — see [LICENSE](LICENSE). Value-for-value support links are listed in [.github/FUNDING.yml](.github/FUNDING.yml).
