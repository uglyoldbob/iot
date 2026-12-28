//! Card identity and per-card key material.
//!
//! # Why this exists
//!
//! A row in `card_keys` used to be the whole story: the bytes stored against it were
//! written to every card programmed with that application, because there was no card
//! identity table, no derivation, and no version to re-key against. With one shared
//! secret per AID, extracting the key from a single card - side channel, probes, or the
//! weaker cipher older rows still use - clones and impersonates every card in the fleet
//! and every holder's credential, and the only remedy is recalling them. That is the
//! invariant this module breaks.
//!
//! Two modes remain, recorded per key in `card_key_policies`:
//!
//! * [`KeyDerivation::PerCard`] derives the bytes for one card as
//!   `HKDF-SHA256(ikm = stored key, salt = uid || version, info = "rust-iot:desfire" ||
//!   aid || slot)`. The stored key is the authority's secret and never leaves it; each
//!   card holds only its own derivative, so pulling one credential yields one
//!   credential.
//! * [`KeyDerivation::Shared`] hands out the stored bytes unchanged, which is correct
//!   only for genuinely shared reader infrastructure - a transport key every gate must
//!   know, say - and is marked as such rather than being the accidental default.
//!
//! Bumping `version` changes every derived key without touching the stored master, which
//! is what turns a compromised card from a fleet recall into a re-personalization.

use zeroize::Zeroizing;

/// How the bytes for one card are obtained from a stored key row.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyDerivation {
    /// Derive per card. The default for anything that authenticates a card.
    PerCard,
    /// Use the stored bytes directly. Shared reader infrastructure only.
    Shared,
}

impl KeyDerivation {
    /// The name stored in `card_key_policies.mode`.
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyDerivation::PerCard => "per-card",
            KeyDerivation::Shared => "shared",
        }
    }

    /// Read back a stored mode. Anything unrecognised is treated as [`KeyDerivation::PerCard`],
    /// because that is the mode that does not spread a single extraction across the fleet.
    pub fn from_stored(stored: &str) -> KeyDerivation {
        match stored {
            "shared" => KeyDerivation::Shared,
            _ => KeyDerivation::PerCard,
        }
    }
}

/// The policy attached to one stored key row.
#[derive(Clone, Copy, Debug)]
pub struct KeyPolicy {
    /// The `card_keys` row this policy belongs to.
    pub key_id: i64,
    /// Whether the key is derived per card or shared.
    pub derivation: KeyDerivation,
    /// The current generation. Raising it re-keys every card that uses this row.
    pub version: i64,
}

impl Default for KeyPolicy {
    /// The safe default: derived per card, generation 1.
    fn default() -> Self {
        Self {
            key_id: 0,
            derivation: KeyDerivation::PerCard,
            version: 1,
        }
    }
}

/// Whether a card is currently allowed to be used.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardStatus {
    /// Programmed and trusted.
    Issued,
    /// Reported lost, or its key material is believed exposed.
    Revoked,
}

impl CardStatus {
    /// The name stored in `cards.status`.
    pub fn as_str(&self) -> &'static str {
        match self {
            CardStatus::Issued => "issued",
            CardStatus::Revoked => "revoked",
        }
    }

    /// Read back a stored status. Anything unrecognised is treated as revoked, so a
    /// damaged row cannot silently restore trust.
    pub fn from_stored(stored: &str) -> CardStatus {
        match stored {
            "issued" => CardStatus::Issued,
            _ => CardStatus::Revoked,
        }
    }
}

/// The domain separation prefix for card key derivation.
const DERIVE_PREFIX: &[u8] = b"rust-iot:desfire:card-key:v1";

/// HKDF-SHA256 (RFC 5869) expand over `info`, keyed by `ikm` and salted by `salt`.
///
/// Written against `ring::hmac` rather than `ring::hkdf` because the `hkdf` API ties the
/// output length to a type-level constant, and these lengths are runtime values taken from
/// [`super::keytypes::CardKeyType::length`].
pub(crate) fn hkdf_sha256(
    ikm: &[u8],
    salt: &[u8],
    info: &[&[u8]],
    out: &mut [u8],
) -> Result<(), DeriveError> {
    let key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, salt);
    // An empty ikm still has to be hashed, and `ring` requires a non-empty input slice,
    // so the empty case is expressed as a zero-length message which HMAC accepts.
    let prk = ring::hmac::sign(&key, ikm);
    let prk = prk.as_ref();

    let block_key = ring::hmac::Key::new(ring::hmac::HMAC_SHA256, prk);
    // `T(i-1)` has to outlive the iteration that produced it, so it is copied into a buffer
    // the loop owns rather than borrowed from the tag.
    let mut previous = [0u8; 32];
    let mut previous_len = 0usize;
    let mut produced = 0usize;
    // RFC 5869 bounds the output at 255 blocks; past that the counter would wrap and the
    // loop would repeat instead of failing.
    for counter in 1u8..=255 {
        let mut ctx = ring::hmac::Context::with_key(&block_key);
        if previous_len > 0 {
            ctx.update(&previous[..previous_len]);
        }
        for part in info {
            ctx.update(part);
        }
        ctx.update(&[counter]);
        let tag = ctx.sign();
        let tag = tag.as_ref();

        let take = std::cmp::min(32, out.len() - produced);
        out[produced..produced + take].copy_from_slice(&tag[..take]);
        produced += take;

        previous.copy_from_slice(tag);
        previous_len = tag.len();
        if produced >= out.len() {
            return Ok(());
        }
    }
    Err(DeriveError::TooLong(out.len()))
}

/// The stored key does not fit the type it claims to be.
///
/// Short material used to be zero padded up to the key length, which turns a truncated row
/// into a key with most of its entropy deleted while still recording a plausible looking
/// `keytype`. That is refused here for the same reason `submit_new_key_form` refuses it at
/// creation time.
#[derive(Debug, PartialEq, Eq)]
pub enum DeriveError {
    /// The stored key is not exactly `length` bytes.
    WrongLength {
        /// Length the key type requires.
        expected: usize,
        /// Length actually stored.
        found: usize,
    },
    /// More key material was asked for than HKDF can produce.
    ///
    /// Unreachable for the key types in [`super::keytypes`], which are 16 and 24 bytes;
    /// stated rather than assumed so a future type cannot silently get a short key.
    TooLong(usize),
}

impl std::fmt::Display for DeriveError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DeriveError::WrongLength { expected, found } => write!(
                f,
                "stored card key is {found} bytes but its type requires {expected}; refusing \
                 to zero pad it into a weaker key"
            ),
            DeriveError::TooLong(requested) => write!(
                f,
                "{requested} bytes exceeds the RFC 5869 limit of 255 blocks of HKDF-SHA256 \
                 output"
            ),
        }
    }
}

impl std::error::Error for DeriveError {}

/// The bytes that go on one card for one key slot.
///
/// `master` is the unwrapped `card_keys` row and must be exactly `length` bytes. For
/// [`KeyDerivation::Shared`] it is returned as-is; otherwise it is expanded with the card
/// identity, so no two cards that differ in uid, slot, application or generation hold the
/// same key.
///
/// The result is [`Zeroizing`]: it is usable key material, and it should not outlive the
/// call that needed it by being left in an ordinary `Vec` on a heap that gets swapped,
/// core dumped or snapshotted.
pub fn derive_card_key(
    master: &[u8],
    derivation: KeyDerivation,
    aid: &[u8; 3],
    slot: u8,
    uid: &[u8],
    version: i64,
    length: usize,
) -> Result<Zeroizing<Vec<u8>>, DeriveError> {
    if master.len() != length {
        return Err(DeriveError::WrongLength {
            expected: length,
            found: master.len(),
        });
    }

    if derivation == KeyDerivation::Shared {
        return Ok(Zeroizing::new(master.to_vec()));
    }

    let mut salt = Vec::with_capacity(uid.len() + 8);
    salt.extend_from_slice(uid);
    salt.extend_from_slice(&version.to_le_bytes());

    let mut out = Zeroizing::new(vec![0u8; length]);
    hkdf_sha256(master, &salt, &[DERIVE_PREFIX, aid, &[slot]], &mut out)?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    const MASTER: &[u8] = &[
        0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e,
        0x0f,
    ];
    const AID: &[u8; 3] = &[0xaa, 0xbb, 0xcc];
    const UID: &[u8] = &[0x04, 0x11, 0x22, 0x33];

    fn derive(uid: &[u8], slot: u8, version: i64) -> Vec<u8> {
        derive_card_key(MASTER, KeyDerivation::PerCard, AID, slot, uid, version, 16)
            .unwrap()
            .to_vec()
    }

    #[test]
    fn derivation_is_deterministic() {
        assert_eq!(derive(UID, 0, 1), derive(UID, 0, 1));
    }

    #[test]
    fn every_card_gets_a_different_key() {
        assert_ne!(derive(UID, 0, 1), derive(&[0x04, 0x11, 0x22, 0x34], 0, 1));
    }

    #[test]
    fn every_slot_gets_a_different_key() {
        assert_ne!(derive(UID, 0, 1), derive(UID, 1, 1));
    }

    #[test]
    fn every_application_gets_a_different_key() {
        let other = [0xaa, 0xbb, 0xcd];
        assert_ne!(
            derive_card_key(MASTER, KeyDerivation::PerCard, AID, 0, UID, 1, 16)
                .unwrap()
                .to_vec(),
            derive_card_key(MASTER, KeyDerivation::PerCard, &other, 0, UID, 1, 16)
                .unwrap()
                .to_vec(),
        );
    }

    #[test]
    fn raising_the_version_rekeys_the_card() {
        assert_ne!(derive(UID, 0, 1), derive(UID, 0, 2));
    }

    #[test]
    fn the_derived_key_is_not_the_master() {
        assert_ne!(derive(UID, 0, 1), MASTER.to_vec());
        // Nor is it a prefix of it, which a sloppy KDF could produce.
        assert!(!derive(UID, 0, 1).starts_with(MASTER));
    }

    #[test]
    fn both_supported_key_lengths_come_out_right() {
        for len in [16usize, 24] {
            let mut out = Zeroizing::new(vec![0u8; len]);
            hkdf_sha256(MASTER, UID, &[DERIVE_PREFIX, AID, &[0]], &mut out).unwrap();
            assert_eq!(out.len(), len);
            assert!(out.iter().any(|b| *b != 0), "output must not be zero");
        }
    }

    #[test]
    fn a_24_byte_master_fills_a_24_byte_key() {
        let master: Vec<u8> = (0..24u8).collect();
        let k = derive_card_key(&master, KeyDerivation::PerCard, AID, 2, UID, 1, 24).unwrap();
        assert_eq!(k.len(), 24);
        assert_ne!(k.as_slice(), &master[..]);
    }

    #[test]
    fn shared_mode_is_handed_out_unchanged() {
        let k = derive_card_key(MASTER, KeyDerivation::Shared, AID, 0, UID, 1, 16).unwrap();
        assert_eq!(k.as_slice(), MASTER);
    }

    #[test]
    fn short_stored_keys_are_refused_not_zero_padded() {
        // A 15 byte row against a 16 byte type used to be padded up, which quietly deletes
        // a byte of key while the row still records a plausible looking `keytype`.
        assert_eq!(
            derive_card_key(&MASTER[..15], KeyDerivation::Shared, AID, 0, UID, 1, 16),
            Err(DeriveError::WrongLength {
                expected: 16,
                found: 15
            })
        );
        assert_eq!(
            derive_card_key(&MASTER[..15], KeyDerivation::PerCard, AID, 0, UID, 1, 16),
            Err(DeriveError::WrongLength {
                expected: 16,
                found: 15
            })
        );
    }

    #[test]
    fn hkdf_matches_rfc_5869_case_one() {
        // RFC 5869 appendix A.1, SHA-256: 22 byte ikm, 13 byte salt, 10 byte info, L = 42.
        // The expected bytes came from an independent implementation (Python's hmac and
        // hashlib) rather than from memory, and L = 42 deliberately exercises the
        // multi-block path.
        let ikm = [0x0bu8; 22];
        let salt: Vec<u8> = (0..13u8).collect();
        let info: Vec<u8> = (0xf0..0xfa).collect();
        let expected: [u8; 42] = [
            0x3c, 0xb2, 0x5f, 0x25, 0xfa, 0xac, 0xd5, 0x7a, 0x90, 0x43, 0x4f, 0x64, 0xd0, 0x36,
            0x2f, 0x2a, 0x2d, 0x2d, 0x0a, 0x90, 0xcf, 0x1a, 0x5a, 0x4c, 0x5d, 0xb0, 0x2d, 0x56,
            0xec, 0xc4, 0xc5, 0xbf, 0x34, 0x00, 0x72, 0x08, 0xd5, 0xb8, 0x87, 0x18, 0x58, 0x65,
        ];
        let mut out = [0u8; 42];
        hkdf_sha256(&ikm, &salt, &[&info], &mut out).unwrap();
        assert_eq!(out, expected, "HKDF-SHA256 does not match RFC 5869 A.1");
    }

    #[test]
    fn an_impossible_output_length_is_an_error_not_a_short_key() {
        let mut out = vec![0u8; 255 * 32 + 1];
        assert_eq!(
            hkdf_sha256(MASTER, UID, &[DERIVE_PREFIX], &mut out),
            Err(DeriveError::TooLong(255 * 32 + 1))
        );
    }

    #[test]
    fn unrecognised_modes_default_to_the_contained_one() {
        assert_eq!(
            KeyDerivation::from_stored("nonsense"),
            KeyDerivation::PerCard
        );
        assert_eq!(KeyDerivation::from_stored("shared"), KeyDerivation::Shared);
    }

    #[test]
    fn unrecognised_status_does_not_restore_trust() {
        assert_eq!(CardStatus::from_stored("issued"), CardStatus::Issued);
        assert_eq!(CardStatus::from_stored(""), CardStatus::Revoked);
        assert_eq!(CardStatus::from_stored("Issued"), CardStatus::Revoked);
    }
}
