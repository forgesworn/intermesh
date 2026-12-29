#![forbid(unsafe_code)]
#![doc = "NIP-01, NIP-17, NIP-44 v2, NIP-65, NIP-78, and nsec-tree identity primitives for intermesh."]

pub mod error;
pub mod event;
pub mod identity;
pub mod nip17;
pub mod nip44;

pub use error::NostrError;
pub use event::{
    compute_event_id, parse_nip65_relays, sign_event, verify_event, NostrEvent, KIND_GIFT_WRAP,
    KIND_NIP65_RELAYS, KIND_NIP78_APP_DATA, KIND_RUMOR_DM, KIND_SEAL,
};
pub use identity::{
    create_blind_proof, create_full_proof, decode_nsec, encode_nsec, from_nip78_event,
    generate_secret, pubkey_from_secret, to_nip78_unsigned_event, verify_proof, DerivedIdentity,
    LinkageProof, NsecTreeRoot, UnsignedNip78Event,
};
pub use nip17::{gift_wrap, gift_wrap_with_params, unwrap_gift_wrap};
pub use nip44::{
    decrypt as nip44_decrypt, encrypt as nip44_encrypt, encrypt_random as nip44_encrypt_random,
};
