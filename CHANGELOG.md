# Changelog

All notable changes to `intermesh` are recorded in this file.

## [0.2.0] - 2026-12-29

### Added
- Native KithMoot `stdio` room bridge connector (`[kithmoot]`, `[[kithmoot_routes]]`, `Network::KithMoot`, and `examples/kithmoot-room-bridge.toml`) bridging private KithMoot room channels to Meshtastic and MeshCore radios with clean `{"op":"leave"}` shutdown.
- Opt-in NIP-42 `AUTH` (`kind:22242`, `allow_nip42_auth = true`) support for private ForgeSworn `Wok` and self-hosted relays (`examples/wok-private-relay.toml`).
- New operator subcommands: `intermesh ports`, `intermesh probe`, `intermesh status`, and `intermesh init`, plus `--json` output across `ports`, `probe`, `status`, `check`, `keygen`, and `derive`, and `--verbose` roster output in `check`.
- Graceful `SIGTERM` shutdown alongside `SIGINT` so `systemd` and `launchd` stops flush `state.json` cleanly.
- Nostr WebSocket Ping/Pong keepalive (`45s` ping, `90s` idle reconnect) and MeshCore dynamic contact refresh (`PUSH_ADVERT`, `PUSH_NEW_ADVERT`, `PUSH_CONTACT_DELETED`, and 300s periodic refresh).
- Multi-platform SHA-pinned release workflow (`.github/workflows/release-binaries.yml`) producing Linux/macOS tarballs, `SHA256SUMS.txt`, and build provenance attestations, plus `scripts/install.sh`, `Dockerfile`, `SECURITY.md`, `THIRD_PARTY_NOTICES.md`, `scripts/check-licences.sh`, `docs/FORGESWORN-ECOSYSTEM.md`, runnable doc-tests, and `robustness.rs`.

### Fixed
- `intermesh check` now emits `[WARN]` when a configured `[[direct_routes]].meshcore_pubkey` prefix is missing from the MeshCore companion contact table.

## [0.1.1] - 2026-12-29

### Fixed
- Expanded leading `~/` and exact `~` paths against `HOME` in `bridge.state_file` and `nostr.nsec_file` (`Config::normalize_paths()`).

### Documentation
- Added `examples/meshcore-nostr.toml`, hardened `docs/SETUP-GUIDE.md`, defaulted Nostr examples to pre-derived `bridge.nsec`, and added `llms.txt` and `llms-full.txt`.

## [0.1.0] - 2026-12-29

### Added
- Initial clean-room MIT Rust workspace (`intermesh-core`, `intermesh-nostr`, `intermesh`) bridging Meshtastic, MeshCore, and Nostr (`NIP-17`, `NIP-44`, `NIP-65`, `NIP-78`, `nsec-tree` v1.5.1), persisted `0600` deduplication and EU 868 rolling airtime accounting, `intermesh check`, `intermesh keygen`, `intermesh derive`, and systemd/launchd templates.
