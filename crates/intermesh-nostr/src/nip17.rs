//! NIP-17 direct messages (NIP-59 gift wrap `1059` -> seal `13` -> rumor `14`).

use serde_json::{json, Value};

use intermesh_core::model::hex_encode;
use intermesh_core::wire::nostr::NostrDm;

use crate::error::NostrError;
use crate::event::{
    compute_event_id, decode_lower_hex, sign_event_with_aux, verify_event, NostrEvent,
    KIND_GIFT_WRAP, KIND_RUMOR_DM, KIND_SEAL,
};
use crate::identity::{generate_secret, pubkey_from_secret};
use crate::nip44::{decrypt, encrypt};

const TWO_DAYS_SECS: u64 = 172_800;

/// Wraps a plaintext DM into a NIP-17 kind `1059` gift wrap with randomized ephemeral key and jitter.
pub fn gift_wrap(
    sender_sk: &[u8; 32],
    recipient_pk: &[u8; 32],
    text: &str,
    now_secs: u64,
) -> Result<NostrEvent, NostrError> {
    let ephemeral_sk = generate_secret();
    let mut seal_nonce = [0u8; 32];
    let mut wrap_nonce = [0u8; 32];
    let mut aux = [0u8; 32];
    getrandom::fill(&mut seal_nonce).map_err(|_| NostrError::Nip17("OS CSPRNG unavailable"))?;
    getrandom::fill(&mut wrap_nonce).map_err(|_| NostrError::Nip17("OS CSPRNG unavailable"))?;
    getrandom::fill(&mut aux).map_err(|_| NostrError::Nip17("OS CSPRNG unavailable"))?;

    let seal_jitter =
        getrandom::u64().map_err(|_| NostrError::Nip17("OS CSPRNG unavailable"))? % TWO_DAYS_SECS;
    let wrap_jitter =
        getrandom::u64().map_err(|_| NostrError::Nip17("OS CSPRNG unavailable"))? % TWO_DAYS_SECS;

    gift_wrap_with_params(
        sender_sk,
        recipient_pk,
        &ephemeral_sk,
        text,
        now_secs,
        now_secs.saturating_sub(seal_jitter),
        now_secs.saturating_sub(wrap_jitter),
        seal_nonce,
        wrap_nonce,
        &aux,
    )
}

/// Deterministic NIP-17 gift-wrap constructor for golden tests.
#[allow(clippy::too_many_arguments)]
pub fn gift_wrap_with_params(
    sender_sk: &[u8; 32],
    recipient_pk: &[u8; 32],
    ephemeral_sk: &[u8; 32],
    text: &str,
    rumor_created_at: u64,
    seal_created_at: u64,
    wrap_created_at: u64,
    seal_nonce: [u8; 32],
    wrap_nonce: [u8; 32],
    aux: &[u8; 32],
) -> Result<NostrEvent, NostrError> {
    let sender_pk = pubkey_from_secret(sender_sk)?;
    let sender_hex = hex_encode(&sender_pk);
    let recipient_hex = hex_encode(recipient_pk);
    let rumor_tags = vec![vec!["p".to_string(), recipient_hex.clone()]];
    let rumor_id = compute_event_id(
        &sender_hex,
        rumor_created_at,
        KIND_RUMOR_DM,
        &rumor_tags,
        text,
    )?;

    let rumor = json!({
        "id": hex_encode(&rumor_id),
        "pubkey": sender_hex,
        "created_at": rumor_created_at,
        "kind": KIND_RUMOR_DM,
        "tags": rumor_tags,
        "content": text,
    });

    let seal_content = encrypt(sender_sk, recipient_pk, &rumor.to_string(), seal_nonce)?;
    let seal = sign_event_with_aux(
        sender_sk,
        seal_created_at,
        KIND_SEAL,
        Vec::new(),
        seal_content,
        aux,
    )?;
    let seal_json = serde_json::to_string(&seal).map_err(|e| NostrError::Json(e.to_string()))?;

    let wrap_content = encrypt(ephemeral_sk, recipient_pk, &seal_json, wrap_nonce)?;
    sign_event_with_aux(
        ephemeral_sk,
        wrap_created_at,
        KIND_GIFT_WRAP,
        vec![vec!["p".to_string(), recipient_hex]],
        wrap_content,
        aux,
    )
}

/// Unwraps and cryptographically verifies a NIP-17 kind `1059` gift wrap addressed to `recipient_sk`.
pub fn unwrap_gift_wrap(recipient_sk: &[u8; 32], wrap: &NostrEvent) -> Result<NostrDm, NostrError> {
    if wrap.kind != KIND_GIFT_WRAP {
        return Err(NostrError::Nip17("expected kind 1059 gift wrap"));
    }
    verify_event(wrap)?;
    let recipient_pk = pubkey_from_secret(recipient_sk)?;
    let wrapper_pk = decode_lower_hex::<32>(&wrap.pubkey).ok_or(NostrError::InvalidPublicKey)?;

    let seal_json = decrypt(recipient_sk, &wrapper_pk, &wrap.content)?;
    let seal: NostrEvent =
        serde_json::from_str(&seal_json).map_err(|e| NostrError::Json(e.to_string()))?;
    if seal.kind != KIND_SEAL {
        return Err(NostrError::Nip17("expected kind 13 seal"));
    }
    if !seal.tags.is_empty() {
        return Err(NostrError::Nip17("seal must have empty tags"));
    }
    verify_event(&seal)?;

    let sender_pk = decode_lower_hex::<32>(&seal.pubkey).ok_or(NostrError::InvalidPublicKey)?;
    let rumor_json = decrypt(recipient_sk, &sender_pk, &seal.content)?;
    let rumor: Value =
        serde_json::from_str(&rumor_json).map_err(|e| NostrError::Json(e.to_string()))?;

    let kind = rumor["kind"]
        .as_u64()
        .ok_or(NostrError::Nip17("rumor missing kind"))?;
    if kind != u64::from(KIND_RUMOR_DM) {
        return Err(NostrError::Nip17("expected kind 14 rumor"));
    }

    let rumor_pubkey = rumor["pubkey"]
        .as_str()
        .ok_or(NostrError::Nip17("rumor missing pubkey"))?;
    if rumor_pubkey != seal.pubkey {
        return Err(NostrError::Nip17("rumor pubkey does not match seal signer"));
    }

    let created_at = rumor["created_at"]
        .as_u64()
        .ok_or(NostrError::Nip17("rumor missing created_at"))?;
    let content = rumor["content"]
        .as_str()
        .ok_or(NostrError::Nip17("rumor missing content"))?
        .to_string();

    let tags_arr = rumor["tags"]
        .as_array()
        .ok_or(NostrError::Nip17("rumor missing tags"))?;
    let mut tags: Vec<Vec<String>> = Vec::with_capacity(tags_arr.len());
    let mut p_recipients: Vec<[u8; 32]> = Vec::new();
    for entry in tags_arr {
        let items = entry
            .as_array()
            .ok_or(NostrError::Nip17("rumor tag must be array"))?;
        let mut row = Vec::with_capacity(items.len());
        for s in items {
            let text = s
                .as_str()
                .ok_or(NostrError::Nip17("rumor tag item must be string"))?;
            row.push(text.to_string());
        }
        if row.first().map(String::as_str) == Some("p") {
            if let Some(hex_pk) = row.get(1) {
                let pk = decode_lower_hex::<32>(hex_pk)
                    .ok_or(NostrError::Nip17("invalid p tag pubkey"))?;
                p_recipients.push(pk);
            }
        }
        tags.push(row);
    }

    if !p_recipients.contains(&recipient_pk) {
        return Err(NostrError::Nip17("rumor p tag does not include recipient"));
    }

    let computed_id = compute_event_id(rumor_pubkey, created_at, KIND_RUMOR_DM, &tags, &content)?;
    if let Some(claimed_id) = rumor.get("id").and_then(Value::as_str) {
        let parsed =
            decode_lower_hex::<32>(claimed_id).ok_or(NostrError::Nip17("invalid rumor id hex"))?;
        if parsed != computed_id {
            return Err(NostrError::Nip17("rumor id mismatch"));
        }
    }

    Ok(NostrDm {
        event_id: computed_id,
        pubkey: sender_pk,
        recipient: recipient_pk,
        created_at,
        content,
    })
}
