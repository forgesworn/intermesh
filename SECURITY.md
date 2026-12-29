# Security Policy

## Reporting a vulnerability

Please do **not** open public GitHub issues for undisclosed vulnerabilities in `intermesh`, key handling, Nostr gift-wrap verification, or radio stream parsing.

Report security issues privately using GitHub Private Vulnerability Reporting on `forgesworn/intermesh` (`Security` -> `Report a vulnerability`) or via the security contact published on `forgesworn.dev`. Include affected versions (`intermesh --version`), reproduction steps, and any relevant test vectors or crash traces.

## Security and privacy boundaries

`intermesh` is an off-grid and bridge daemon, not an air-gapped enclave or RF privacy guarantee:

1. **LoRa radio traffic is unencrypted or group-keyed RF:** Any receiver within radio range can detect transmissions and estimate transmitter direction. MeshCore channel frames (`RESP_CHANNEL_MSG*`) also carry no authenticated sender key on the wire.
2. **Bridge host sees plaintext:** The host running `intermesh` decrypts incoming NIP-17 wraps (`kind:1059`) before writing text to local radios, and translates inbound radio text before wrapping outbound Nostr DMs.
3. **Nostr relays observe network metadata:** NIP-17 uses ephemeral wrap keys and randomized timestamps, yet your bridge host still opens WebSocket connections to its configured relays. Prefer trusted or self-hosted relays (`Wok`), enable `allow_nip42_auth = true` **only** on relays you trust, and use a derived `nsec-tree` persona (`bridge.nsec`, `chmod 600`) rather than your root key.
4. **KithMoot agent process boundary:** When `[kithmoot]` is enabled, `intermesh` passes room text to and from `kithmoot-agent` over local pipes with no sandbox around the spawned agent process beyond OS user permissions.
5. **Local key and state files:** `nsec_file`, `link_file`, and `state_file` must be owner-only (`0600`) regular files on Unix. `intermesh` refuses overly permissive key or state files at startup.
