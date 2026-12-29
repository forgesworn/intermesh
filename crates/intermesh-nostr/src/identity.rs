//! Deterministic Nostr sub-identity derivation (`nsec-tree` Protocol v1.2,
//! compatible with `v1.6.0` stable and `v1.7.0-alpha.2` frozen vectors)
//! and NIP-78 linkage proofs.

use bech32::primitives::decode::CheckedHrpstring;
use bech32::{Bech32, Hrp};
use hmac::{Hmac, KeyInit, Mac};
use k256::schnorr::signature::{Signer, Verifier};
use k256::schnorr::{Signature, SigningKey, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use zeroize::{Zeroize, Zeroizing};

use intermesh_core::model::hex_encode;
use intermesh_core::wire::nostr::encode_npub;

use crate::error::NostrError;
use crate::event::{decode_lower_hex, NostrEvent, KIND_NIP78_APP_DATA};

type HmacSha256 = Hmac<Sha256>;

const DOMAIN_PREFIX: &[u8] = b"nsec-tree\0";
const NSEC_ROOT_LABEL: &[u8] = b"nsec-tree-root";
const MAX_PURPOSE_BYTES: usize = 255;
const NSEC_TREE_D_PREFIX: &str = "nsec-tree:";

/// Purpose string for root-only rendezvous identity derivation (`nsec-tree` v1.6.0).
pub const RENDEZVOUS_PURPOSE: &str = "rendezvous";

/// Encodes a 32-byte secret key as lowercase NIP-19 `nsec1...`, wrapped in `Zeroizing`.
#[must_use]
pub fn encode_nsec(secret: &[u8; 32]) -> Zeroizing<String> {
    let hrp = Hrp::parse_unchecked("nsec");
    let encoded = bech32::encode::<Bech32>(hrp, secret).expect("32-byte nsec fits Bech32");
    Zeroizing::new(encoded)
}

/// Decodes a lowercase NIP-19 `nsec1...` string into a zeroised 32-byte secret key.
pub fn decode_nsec(s: &str) -> Result<Zeroizing<[u8; 32]>, NostrError> {
    if s.bytes().any(|b| b.is_ascii_uppercase()) {
        return Err(NostrError::InvalidBech32);
    }
    let checked = CheckedHrpstring::new::<Bech32>(s).map_err(|_| NostrError::InvalidBech32)?;
    if checked.hrp().as_str() != "nsec" {
        return Err(NostrError::InvalidBech32);
    }
    let mut data: Vec<u8> = checked.byte_iter().collect();
    if data.len() != 32 {
        data.zeroize();
        return Err(NostrError::InvalidSecretKey);
    }
    let mut key = Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&data);
    data.zeroize();
    let _ = SigningKey::from_bytes((&*key).into()).map_err(|_| NostrError::InvalidSecretKey)?;
    Ok(key)
}

/// Derives the 32-byte x-only BIP-340 public key for a valid 32-byte secret key.
pub fn pubkey_from_secret(secret: &[u8; 32]) -> Result<[u8; 32], NostrError> {
    let sk = SigningKey::from_bytes(secret.into()).map_err(|_| NostrError::InvalidSecretKey)?;
    Ok(sk.verifying_key().to_bytes().into())
}

/// Generates a fresh random valid secp256k1 secret key using OS entropy.
#[must_use]
pub fn generate_secret() -> Zeroizing<[u8; 32]> {
    let mut key = Zeroizing::new([0u8; 32]);
    loop {
        getrandom::fill(key.as_mut()).expect("OS CSPRNG unavailable");
        if SigningKey::from_bytes((&*key).into()).is_ok() {
            return key;
        }
    }
}

/// Root of an `nsec-tree` key hierarchy, zeroised on drop.
pub struct NsecTreeRoot {
    secret: Zeroizing<[u8; 32]>,
    master_pubkey: [u8; 32],
    master_npub: String,
}

impl NsecTreeRoot {
    /// Creates a tree root from an `nsec1...` string via the `nsec-tree-root` HMAC intermediate.
    pub fn from_nsec(nsec: &str) -> Result<Self, NostrError> {
        let secret = decode_nsec(nsec)?;
        Self::from_nsec_bytes(&secret)
    }

    /// Creates a tree root from raw 32-byte secret key material via `HMAC-SHA256(nsec, "nsec-tree-root")`.
    pub fn from_nsec_bytes(nsec_bytes: &[u8; 32]) -> Result<Self, NostrError> {
        let _ =
            SigningKey::from_bytes(nsec_bytes.into()).map_err(|_| NostrError::InvalidSecretKey)?;
        let mut mac =
            HmacSha256::new_from_slice(nsec_bytes).map_err(|_| NostrError::InvalidSecretKey)?;
        mac.update(NSEC_ROOT_LABEL);
        let mut root_secret: Zeroizing<[u8; 32]> =
            Zeroizing::new(mac.finalize().into_bytes().into());
        let master_pubkey = pubkey_from_secret(&root_secret)?;
        let master_npub = encode_npub(&master_pubkey);
        // Ensure zeroisation if pubkey failed above; otherwise move into Self.
        let root_copy = Zeroizing::new(*root_secret);
        root_secret.zeroize();
        Ok(Self {
            secret: root_copy,
            master_pubkey,
            master_npub,
        })
    }

    #[must_use]
    pub fn master_pubkey(&self) -> [u8; 32] {
        self.master_pubkey
    }

    #[must_use]
    pub fn master_npub(&self) -> &str {
        &self.master_npub
    }

    #[must_use]
    pub fn master_secret(&self) -> &[u8; 32] {
        &self.secret
    }

    /// Derives a child identity for `purpose` and `index`, skipping invalid curve scalars.
    pub fn derive(&self, purpose: &str, index: u32) -> Result<DerivedIdentity, NostrError> {
        validate_purpose(purpose)?;
        let mut current = index;
        loop {
            let mut ctx = Vec::with_capacity(DOMAIN_PREFIX.len() + purpose.len() + 5);
            ctx.extend_from_slice(DOMAIN_PREFIX);
            ctx.extend_from_slice(purpose.as_bytes());
            ctx.push(0x00);
            ctx.extend_from_slice(&current.to_be_bytes());

            let mut mac = HmacSha256::new_from_slice(&*self.secret)
                .map_err(|_| NostrError::InvalidSecretKey)?;
            mac.update(&ctx);
            let mut derived = Zeroizing::new(<[u8; 32]>::from(mac.finalize().into_bytes()));

            if let Ok(pk) = pubkey_from_secret(&derived) {
                return Ok(DerivedIdentity {
                    npub: encode_npub(&pk),
                    public_key: pk,
                    secret_key: derived,
                    purpose: purpose.to_string(),
                    index: current,
                });
            }
            derived.zeroize();
            if current == u32::MAX {
                return Err(NostrError::IndexOverflow);
            }
            current += 1;
        }
    }

    /// Derives a named persona (`purpose = "nostr:persona:<name>"`).
    pub fn derive_persona(
        &self,
        name: &str,
        index: Option<u32>,
    ) -> Result<DerivedIdentity, NostrError> {
        validate_persona_name(name)?;
        let purpose = format!("nostr:persona:{name}");
        self.derive(&purpose, index.unwrap_or(0))
    }

    /// Derives the root-only rendezvous child identity (`purpose = "rendezvous"`).
    pub fn derive_rendezvous(&self, index: Option<u32>) -> Result<DerivedIdentity, NostrError> {
        self.derive(RENDEZVOUS_PURPOSE, index.unwrap_or(0))
    }

    /// Derives a child identity from an already-derived identity (two-level hierarchy).
    pub fn derive_from_identity(
        parent: &DerivedIdentity,
        purpose: &str,
        index: u32,
    ) -> Result<DerivedIdentity, NostrError> {
        let intermediate = Self::from_nsec_bytes(parent.secret_key())?;
        intermediate.derive(purpose, index)
    }
}

/// Derived child identity holding a zeroised 32-byte secret key.
pub struct DerivedIdentity {
    pub npub: String,
    pub public_key: [u8; 32],
    secret_key: Zeroizing<[u8; 32]>,
    pub purpose: String,
    pub index: u32,
}

impl DerivedIdentity {
    #[must_use]
    pub fn secret_key(&self) -> &[u8; 32] {
        &self.secret_key
    }

    #[must_use]
    pub fn nsec(&self) -> Zeroizing<String> {
        encode_nsec(&self.secret_key)
    }
}

/// Schnorr linkage proof tying a derived child identity back to its tree root.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkageProof {
    pub master_pubkey: String,
    pub child_pubkey: String,
    pub purpose: Option<String>,
    pub index: Option<u32>,
    pub attestation: String,
    pub signature: String,
}

/// Unsigned NIP-78 (kind `30078`) linkage-proof event template.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UnsignedNip78Event {
    pub kind: u16,
    pub pubkey: String,
    pub created_at: u64,
    pub tags: Vec<Vec<String>>,
    pub content: String,
}

/// Creates a blind linkage proof (`nsec-tree:own|<master>|<child>`).
pub fn create_blind_proof(
    root: &NsecTreeRoot,
    child: &DerivedIdentity,
) -> Result<LinkageProof, NostrError> {
    let signing_key =
        SigningKey::from_bytes((&*root.secret).into()).map_err(|_| NostrError::InvalidSecretKey)?;
    let master_hex = hex_encode(&root.master_pubkey);
    let child_hex = hex_encode(&child.public_key);
    let attestation = format!("nsec-tree:own|{master_hex}|{child_hex}");
    let sig: Signature = signing_key.sign(attestation.as_bytes());
    Ok(LinkageProof {
        master_pubkey: master_hex,
        child_pubkey: child_hex,
        purpose: None,
        index: None,
        attestation,
        signature: hex_encode(&sig.to_bytes()),
    })
}

/// Creates a full linkage proof (`nsec-tree:link|<master>|<child>|<purpose>|<index>`).
pub fn create_full_proof(
    root: &NsecTreeRoot,
    child: &DerivedIdentity,
) -> Result<LinkageProof, NostrError> {
    validate_proof_purpose(&child.purpose)?;
    let signing_key =
        SigningKey::from_bytes((&*root.secret).into()).map_err(|_| NostrError::InvalidSecretKey)?;
    let master_hex = hex_encode(&root.master_pubkey);
    let child_hex = hex_encode(&child.public_key);
    let attestation = format!(
        "nsec-tree:link|{master_hex}|{child_hex}|{}|{}",
        child.purpose, child.index
    );
    let sig: Signature = signing_key.sign(attestation.as_bytes());
    Ok(LinkageProof {
        master_pubkey: master_hex,
        child_pubkey: child_hex,
        purpose: Some(child.purpose.clone()),
        index: Some(child.index),
        attestation,
        signature: hex_encode(&sig.to_bytes()),
    })
}

/// Verifies structural validity, canonical attestation reconstruction, and Schnorr signature.
pub fn verify_proof(proof: &LinkageProof) -> Result<bool, NostrError> {
    let Some(expected) = canonical_attestation(proof) else {
        return Ok(false);
    };
    if proof.attestation != expected {
        return Ok(false);
    }
    let Some(master_bytes) = decode_lower_hex::<32>(&proof.master_pubkey) else {
        return Ok(false);
    };
    let Some(sig_bytes) = decode_lower_hex::<64>(&proof.signature) else {
        return Ok(false);
    };
    let vk = VerifyingKey::from_bytes((&master_bytes).into())
        .map_err(|_| NostrError::InvalidPublicKey)?;
    let sig =
        Signature::try_from(sig_bytes.as_slice()).map_err(|_| NostrError::InvalidSignature)?;
    Ok(vk.verify(expected.as_bytes(), &sig).is_ok())
}

/// Converts a `LinkageProof` into an unsigned kind `30078` NIP-78 event.
pub fn to_nip78_unsigned_event(
    proof: &LinkageProof,
    created_at: u64,
) -> Result<UnsignedNip78Event, NostrError> {
    let Some(expected) = canonical_attestation(proof) else {
        return Err(NostrError::InvalidProof("structurally malformed proof"));
    };
    if proof.attestation != expected {
        return Err(NostrError::InvalidProof(
            "attestation does not match canonical form",
        ));
    }
    let mut tags = vec![
        vec![
            "d".to_string(),
            format!("{NSEC_TREE_D_PREFIX}{}", proof.child_pubkey),
        ],
        vec!["p".to_string(), proof.child_pubkey.clone()],
    ];
    if let (Some(purpose), Some(index)) = (&proof.purpose, proof.index) {
        tags.push(vec!["purpose".to_string(), purpose.clone()]);
        tags.push(vec!["index".to_string(), index.to_string()]);
    }
    tags.push(vec!["attestation".to_string(), proof.attestation.clone()]);
    tags.push(vec!["proof-sig".to_string(), proof.signature.clone()]);

    Ok(UnsignedNip78Event {
        kind: KIND_NIP78_APP_DATA,
        pubkey: proof.master_pubkey.clone(),
        created_at,
        tags,
        content: String::new(),
    })
}

/// Extracts a `LinkageProof` from a NIP-78 event while rejecting duplicate-tag smuggling.
pub fn from_nip78_event(event: &NostrEvent) -> Result<LinkageProof, NostrError> {
    if event.kind != KIND_NIP78_APP_DATA {
        return Err(NostrError::InvalidProof("expected kind 30078"));
    }
    let d_val =
        single_tag_value(&event.tags, "d")?.ok_or(NostrError::InvalidProof("missing d tag"))?;
    let p_val =
        single_tag_value(&event.tags, "p")?.ok_or(NostrError::InvalidProof("missing p tag"))?;
    let expected_d = format!("{NSEC_TREE_D_PREFIX}{p_val}");
    if d_val != expected_d {
        return Err(NostrError::InvalidProof("d tag does not match p tag"));
    }
    let attestation = single_tag_value(&event.tags, "attestation")?
        .ok_or(NostrError::InvalidProof("missing attestation tag"))?
        .to_string();
    let signature = single_tag_value(&event.tags, "proof-sig")?
        .ok_or(NostrError::InvalidProof("missing proof-sig tag"))?
        .to_string();

    let purpose = single_tag_value(&event.tags, "purpose")?.map(ToString::to_string);
    let index_raw = single_tag_value(&event.tags, "index")?;
    let index = match index_raw {
        Some(raw) => {
            if raw.is_empty()
                || (raw.len() > 1 && raw.starts_with('0'))
                || !raw.bytes().all(|b| b.is_ascii_digit())
            {
                return Err(NostrError::InvalidProof("invalid index tag"));
            }
            Some(
                raw.parse::<u32>()
                    .map_err(|_| NostrError::InvalidProof("index out of u32 range"))?,
            )
        }
        None => None,
    };

    let proof = LinkageProof {
        master_pubkey: event.pubkey.clone(),
        child_pubkey: p_val.to_string(),
        purpose,
        index,
        attestation,
        signature,
    };
    let expected =
        canonical_attestation(&proof).ok_or(NostrError::InvalidProof("malformed proof fields"))?;
    if proof.attestation != expected {
        return Err(NostrError::InvalidProof(
            "attestation does not match extracted tags",
        ));
    }
    Ok(proof)
}

fn single_tag_value<'a>(
    tags: &'a [Vec<String>],
    name: &str,
) -> Result<Option<&'a str>, NostrError> {
    let mut found: Option<&'a str> = None;
    for tag in tags {
        if tag.first().map(String::as_str) == Some(name) {
            if found.is_some() {
                return Err(NostrError::InvalidProof("duplicate tag smuggled"));
            }
            found = Some(tag.get(1).map(String::as_str).unwrap_or(""));
        }
    }
    Ok(found)
}

fn canonical_attestation(proof: &LinkageProof) -> Option<String> {
    decode_lower_hex::<32>(&proof.master_pubkey)?;
    decode_lower_hex::<32>(&proof.child_pubkey)?;
    match (&proof.purpose, proof.index) {
        (None, None) => Some(format!(
            "nsec-tree:own|{}|{}",
            proof.master_pubkey, proof.child_pubkey
        )),
        (Some(purpose), Some(index)) => {
            if validate_proof_purpose(purpose).is_err() {
                return None;
            }
            Some(format!(
                "nsec-tree:link|{}|{}|{}|{}",
                proof.master_pubkey, proof.child_pubkey, purpose, index
            ))
        }
        _ => None,
    }
}

fn contains_control_char(s: &str) -> bool {
    s.chars().any(|c| {
        let n = c as u32;
        n < 0x20 || n == 0x7f
    })
}

fn validate_purpose(purpose: &str) -> Result<(), NostrError> {
    if purpose.is_empty() {
        return Err(NostrError::InvalidPurpose("purpose must not be empty"));
    }
    if purpose.len() > MAX_PURPOSE_BYTES {
        return Err(NostrError::InvalidPurpose("purpose exceeds 255 bytes"));
    }
    if purpose.contains('\0') {
        return Err(NostrError::InvalidPurpose(
            "purpose must not contain null bytes",
        ));
    }
    if purpose.trim().is_empty() {
        return Err(NostrError::InvalidPurpose(
            "purpose must not be whitespace-only",
        ));
    }
    Ok(())
}

fn validate_proof_purpose(purpose: &str) -> Result<(), NostrError> {
    validate_purpose(purpose)?;
    if purpose.contains('|') {
        return Err(NostrError::InvalidPurpose(
            "purpose in linkage proof must not contain '|'",
        ));
    }
    if contains_control_char(purpose) {
        return Err(NostrError::InvalidPurpose(
            "purpose in linkage proof must not contain control characters",
        ));
    }
    Ok(())
}

fn validate_persona_name(name: &str) -> Result<(), NostrError> {
    if name.is_empty() {
        return Err(NostrError::InvalidPersonaName(
            "persona name must not be empty",
        ));
    }
    if name.trim().is_empty() {
        return Err(NostrError::InvalidPersonaName(
            "persona name must not be whitespace-only",
        ));
    }
    if name.contains('|') {
        return Err(NostrError::InvalidPersonaName(
            "persona name must not contain '|'",
        ));
    }
    if contains_control_char(name) {
        return Err(NostrError::InvalidPersonaName(
            "persona name must not contain control characters",
        ));
    }
    Ok(())
}
