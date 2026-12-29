#![forbid(unsafe_code)]
//! NIP-01, NIP-17, NIP-42, NIP-44 v2, NIP-65, NIP-78, and `nsec-tree` identity primitives for `intermesh`.
//!
//! ```
//! use intermesh_nostr::{encode_nsec, generate_secret, pubkey_from_secret, NsecTreeRoot};
//!
//! let root_sk = generate_secret();
//! let root_nsec = encode_nsec(&root_sk);
//! let tree = NsecTreeRoot::from_nsec(&root_nsec).unwrap();
//! let persona = tree.derive_persona("intermesh", Some(0)).unwrap();
//! assert_eq!(persona.public_key, pubkey_from_secret(persona.secret_key()).unwrap());
//! ```

pub mod error;
pub mod event;
pub mod identity;
pub mod nip17;
pub mod nip44;

pub use error::NostrError;
pub use event::{
    build_nip42_auth_event, compute_event_id, parse_nip65_relays, sign_event, verify_event,
    NostrEvent, KIND_AUTH, KIND_GIFT_WRAP, KIND_NIP65_RELAYS, KIND_NIP78_APP_DATA, KIND_RUMOR_DM,
    KIND_SEAL,
};
pub use identity::{
    create_blind_proof, create_full_proof, decode_nsec, encode_nsec, from_nip78_event,
    generate_secret, pubkey_from_secret, to_nip78_unsigned_event, verify_proof, DerivedIdentity,
    LinkageProof, NsecTreeRoot, UnsignedNip78Event, RENDEZVOUS_PURPOSE,
};
pub use nip17::{gift_wrap, gift_wrap_with_params, unwrap_gift_wrap};
pub use nip44::{
    decrypt as nip44_decrypt, encrypt as nip44_encrypt, encrypt_random as nip44_encrypt_random,
};
