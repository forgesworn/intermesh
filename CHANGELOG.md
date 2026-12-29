# Changelog

All notable changes to `intermesh` are recorded in this file.

## [0.3.1] - 2026-12-29

### Fixed
- Built Linux `x86_64` and `arm64` release binaries inside `rust:1.94-bookworm` (`glibc 2.36`) to eliminate `GLIBC_2.39` runtime errors on Debian 12 Bookworm and Raspberry Pi OS Bookworm.
- Switched `.deb` packaging (`scripts/build-deb.sh`) to `-Zxz` compression with `Depends: libc6 (>= 2.36)` and added a `debian:bookworm-slim` `dpkg -i` + GLIBC symbol check in `release-binaries.yml`.

## [0.3.0] - 2026-12-29

### Added
- Multi-contact `@alias` addressing (`[[contacts]]` in config, `Router::with_contacts`, `parse_alias_address`, sender authorisation across contacts/routes, `intermesh check` MeshCore contact warnings, and `examples/multi-contact-aliases.toml`).
- Opt-in clean-room Meshtastic `Position` (`PORT_POSITION_APP`) and `Telemetry` (`PORT_TELEMETRY_APP` device and environment metrics) decoding and forwarding (`forward_position`, `position_precision_decimals` defaulting to `2` decimal places, and `forward_telemetry`, all disabled by default for OPSEC).
- Native Debian `.deb` packaging (`scripts/build-deb.sh`) integrated into `release-binaries.yml` for `amd64` and `arm64`, included in `SHA256SUMS.txt` and SLSA build provenance attestations.

## [0.2.3] - 2026-12-29

### Added
- Upgraded clean-room `nsec-tree` implementation in `intermesh-nostr` to Protocol v1.2 (`v1.6.0` stable + `v1.7.0-alpha.2` frozen vectors): added `RENDEZVOUS_PURPOSE`, `NsecTreeRoot::derive_rendezvous`, `NsecTreeRoot::derive_from_identity`, and all 14 frozen Signet vault test vectors.
- Aligned raw `validate_purpose` vs `validate_proof_purpose` rules with canonical `nsec-tree` (allowing `|` in raw purposes while rejecting `|` and control characters in linkage proof purposes).
- Configured Forge CI (`.forge/ci`) to run `ci/check.sh` on the offline `forge-rust-public` builder with locked `Cargo.lock` dependency provisioning.

## [0.2.2] - 2026-12-29

### Fixed
- Replaced bench radio identifiers and host names across documentation and synthetic test vectors with generic examples.
- Recorded the verified 4-radio offline Mode 1 bidirectional LoRa RF bridging results across `README.md`, `docs/SETUP-GUIDE.md`, `llms.txt`, and `llms-full.txt`.

## [0.2.1] - 2026-12-29

### Security
- Eliminated `RUSTSEC-2026-0387` (`crypto-bigint 0.5.5` timing variability) by upgrading `k256` to `0.14.0` (`elliptic-curve 0.14`, `crypto-bigint 0.7.12`), `sha2` to `0.11`, `hmac`/`hkdf` to `0.13`, and replacing `rand_core 0.6` with `getrandom 0.4`.
- Rejected oversized NIP-44 base64 payloads (`> 87,472` bytes) prior to decoding and switched NIP-44 tag verification to `Mac::verify_slice`.
- Bounded outbound Nostr WebSocket client frame and message sizes (`256 KiB`) via `connect_async_with_config`.
- Added `deny.toml` and automated `cargo audit` + `cargo deny check advisories licenses bans sources` CI enforcement, and refreshed `THIRD_PARTY_NOTICES.md`.

### Documentation
- Expanded `README.md` with explicit feature summary, competitor comparison table, 5-step quick start, copyright/ForgeSworn attribution, and support/donation links.
- Added `crates.io` trusted-publishing workflow (`.github/workflows/release-crates.yml`) and workspace metadata inheritance.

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
