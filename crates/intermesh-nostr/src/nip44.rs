//! NIP-44 v2 encryption and decryption (ECDH + HKDF-SHA256 + ChaCha20 + HMAC-SHA256).

use base64::engine::general_purpose::STANDARD;
use base64::Engine;
use hkdf::Hkdf;
use hmac::{Hmac, KeyInit, Mac};
use k256::elliptic_curve::sec1::ToSec1Point;
use k256::{PublicKey, SecretKey};
use sha2::Sha256;
use zeroize::Zeroize;

use crate::error::NostrError;

const VERSION_2: u8 = 2;
const MIN_PLAINTEXT_LEN: usize = 1;
const MAX_PLAINTEXT_LEN: usize = 65_535;
const MIN_PAYLOAD_LEN: usize = 99;
const MAX_PAYLOAD_LEN: usize = 65_603;
const MAX_B64_PAYLOAD_LEN: usize = 87_472;

/// Computes the NIP-44 v2 shared conversation key `HKDF-Extract("nip44-v2", ECDH_x)`.
pub fn conversation_key(sk: &[u8; 32], peer_x: &[u8; 32]) -> Result<[u8; 32], NostrError> {
    let mut sec1 = [0u8; 33];
    sec1[0] = 0x02;
    sec1[1..].copy_from_slice(peer_x);

    let pk = PublicKey::from_sec1_bytes(&sec1).map_err(|_| NostrError::InvalidPublicKey)?;
    let sk = SecretKey::from_bytes(sk.into()).map_err(|_| NostrError::InvalidSecretKey)?;
    let shared = (pk.to_projective() * *sk.to_nonzero_scalar()).to_affine();
    let encoded = shared.to_sec1_point(false);
    let x = encoded.x().ok_or(NostrError::InvalidPublicKey)?;
    let (prk, _) = Hkdf::<Sha256>::extract(Some(b"nip44-v2"), x);
    Ok(prk.into())
}

/// Encrypts `plaintext` for `peer_x` using OS entropy for the 32-byte nonce.
pub fn encrypt_random(
    sk: &[u8; 32],
    peer_x: &[u8; 32],
    plaintext: &str,
) -> Result<String, NostrError> {
    let mut nonce = [0u8; 32];
    getrandom::fill(&mut nonce).map_err(|_| NostrError::Nip44("OS CSPRNG unavailable"))?;
    let out = encrypt(sk, peer_x, plaintext, nonce);
    nonce.zeroize();
    out
}

/// Encrypts `plaintext` under NIP-44 v2 with an explicit 32-byte nonce.
pub fn encrypt(
    sk: &[u8; 32],
    peer_x: &[u8; 32],
    plaintext: &str,
    nonce: [u8; 32],
) -> Result<String, NostrError> {
    let raw = plaintext.as_bytes();
    if raw.len() < MIN_PLAINTEXT_LEN || raw.len() > MAX_PLAINTEXT_LEN {
        return Err(NostrError::Nip44("plaintext length must be 1..=65535"));
    }

    let mut conv = conversation_key(sk, peer_x)?;
    let (mut chacha_key, mut chacha_nonce, mut hmac_key) = message_keys(&conv, &nonce)?;
    conv.zeroize();

    let mut padded = Vec::with_capacity(2 + calc_padded_len(raw.len()));
    padded.extend_from_slice(&(raw.len() as u16).to_be_bytes());
    padded.extend_from_slice(raw);
    padded.resize(2 + calc_padded_len(raw.len()), 0);

    chacha20_xor(&chacha_key, &chacha_nonce, &mut padded);
    let tag = mac(&hmac_key, &nonce, &padded)?;

    chacha_key.zeroize();
    chacha_nonce.zeroize();
    hmac_key.zeroize();

    let mut payload = Vec::with_capacity(1 + 32 + padded.len() + 32);
    payload.push(VERSION_2);
    payload.extend_from_slice(&nonce);
    payload.extend_from_slice(&padded);
    payload.extend_from_slice(&tag);
    Ok(STANDARD.encode(&payload))
}

/// Decrypts and authenticates a base64 NIP-44 v2 payload.
pub fn decrypt(sk: &[u8; 32], peer_x: &[u8; 32], payload_b64: &str) -> Result<String, NostrError> {
    if payload_b64.is_empty()
        || payload_b64.starts_with('#')
        || payload_b64.len() > MAX_B64_PAYLOAD_LEN
    {
        return Err(NostrError::Nip44("unsupported or oversized NIP-44 payload"));
    }
    let raw = STANDARD
        .decode(payload_b64.as_bytes())
        .map_err(|_| NostrError::Nip44("invalid base64"))?;
    if raw.len() < MIN_PAYLOAD_LEN || raw.len() > MAX_PAYLOAD_LEN {
        return Err(NostrError::Nip44("invalid payload length"));
    }
    if raw[0] != VERSION_2 {
        return Err(NostrError::Nip44("unsupported NIP-44 version"));
    }
    let nonce: [u8; 32] = raw[1..33]
        .try_into()
        .map_err(|_| NostrError::Nip44("bad nonce slice"))?;
    let (ct, tag) = raw[33..].split_at(raw.len() - 33 - 32);

    let mut conv = conversation_key(sk, peer_x)?;
    let (mut chacha_key, mut chacha_nonce, mut hmac_key) = message_keys(&conv, &nonce)?;
    conv.zeroize();

    if verify_mac(&hmac_key, &nonce, ct, tag).is_err() {
        chacha_key.zeroize();
        chacha_nonce.zeroize();
        hmac_key.zeroize();
        return Err(NostrError::Nip44("invalid MAC"));
    }

    let mut data = ct.to_vec();
    chacha20_xor(&chacha_key, &chacha_nonce, &mut data);
    chacha_key.zeroize();
    chacha_nonce.zeroize();
    hmac_key.zeroize();

    let res = unpad(&data);
    data.zeroize();
    res
}

fn unpad(padded: &[u8]) -> Result<String, NostrError> {
    if padded.len() < 2 {
        return Err(NostrError::Nip44("truncated padded plaintext"));
    }
    let unpadded_len = u16::from_be_bytes([padded[0], padded[1]]) as usize;
    if !(MIN_PLAINTEXT_LEN..=MAX_PLAINTEXT_LEN).contains(&unpadded_len) {
        return Err(NostrError::Nip44("invalid unpadded length"));
    }
    if padded.len() != 2 + calc_padded_len(unpadded_len) {
        return Err(NostrError::Nip44("invalid padded buffer length"));
    }
    let end = 2 + unpadded_len;
    if padded[end..].iter().any(|&b| b != 0) {
        return Err(NostrError::Nip44("non-zero padding bytes"));
    }
    let text = std::str::from_utf8(&padded[2..end])
        .map_err(|_| NostrError::Nip44("invalid UTF-8 plaintext"))?;
    Ok(text.to_string())
}

type MessageKeys = ([u8; 32], [u8; 12], [u8; 32]);

fn message_keys(conv: &[u8; 32], nonce: &[u8; 32]) -> Result<MessageKeys, NostrError> {
    let hk = Hkdf::<Sha256>::from_prk(conv).map_err(|_| NostrError::Nip44("HKDF PRK error"))?;
    let mut okm = [0u8; 76];
    hk.expand(nonce, &mut okm)
        .map_err(|_| NostrError::Nip44("HKDF expand error"))?;
    let ck: [u8; 32] = okm[..32].try_into().expect("32 bytes");
    let cn: [u8; 12] = okm[32..44].try_into().expect("12 bytes");
    let hk_mac: [u8; 32] = okm[44..76].try_into().expect("32 bytes");
    okm.zeroize();
    Ok((ck, cn, hk_mac))
}

fn calc_padded_len(unpadded_len: usize) -> usize {
    if unpadded_len <= 32 {
        return 32;
    }
    let next_power = 1usize << (usize::BITS - (unpadded_len - 1).leading_zeros());
    let chunk = if next_power <= 256 {
        32
    } else {
        next_power / 8
    };
    chunk * ((unpadded_len - 1) / chunk + 1)
}

fn mac(key: &[u8; 32], nonce: &[u8; 32], ct: &[u8]) -> Result<[u8; 32], NostrError> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).map_err(|_| NostrError::Nip44("HMAC init"))?;
    m.update(nonce);
    m.update(ct);
    Ok(m.finalize().into_bytes().into())
}

fn verify_mac(key: &[u8; 32], nonce: &[u8; 32], ct: &[u8], tag: &[u8]) -> Result<(), NostrError> {
    let mut m = Hmac::<Sha256>::new_from_slice(key).map_err(|_| NostrError::Nip44("HMAC init"))?;
    m.update(nonce);
    m.update(ct);
    m.verify_slice(tag)
        .map_err(|_| NostrError::Nip44("invalid MAC"))
}

fn quarter(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] = (s[d] ^ s[a]).rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] = (s[b] ^ s[c]).rotate_left(7);
}

fn chacha20_xor(key: &[u8; 32], nonce: &[u8; 12], data: &mut [u8]) {
    for (block, chunk) in data.chunks_mut(64).enumerate() {
        let mut st = [0u32; 16];
        st[..4].copy_from_slice(&[0x6170_7865, 0x3320_646e, 0x7962_2d32, 0x6b20_6574]);
        for i in 0..8 {
            st[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().expect("4 bytes"));
        }
        st[12] = block as u32;
        for i in 0..3 {
            st[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().expect("4 bytes"));
        }
        let mut w = st;
        for _ in 0..10 {
            quarter(&mut w, 0, 4, 8, 12);
            quarter(&mut w, 1, 5, 9, 13);
            quarter(&mut w, 2, 6, 10, 14);
            quarter(&mut w, 3, 7, 11, 15);
            quarter(&mut w, 0, 5, 10, 15);
            quarter(&mut w, 1, 6, 11, 12);
            quarter(&mut w, 2, 7, 8, 13);
            quarter(&mut w, 3, 4, 9, 14);
        }
        for (i, b) in chunk.iter_mut().enumerate() {
            let word = w[i / 4].wrapping_add(st[i / 4]);
            *b ^= word.to_le_bytes()[i % 4];
        }
    }
}
