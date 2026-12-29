//! The key types the client will put on a card, and the names the NXP library uses
//! for them.
//!
//! This is the client half of the contract stated by the authority in
//! `src/applets/desfire/keytypes.rs`, which owns the table. The authority stores `AES`
//! and `TKTDES` in `card_keys.keytype`; the NXP library's `com.nxp.nfclib.KeyType` offers
//! exactly `THREEDES`, `TWO_KEY_THREEDES`, `THREE_KEY_THREEDES`, `AES128`, `AES256` and
//! `UNKNOWN` — neither of those two strings. Handing `KeyType` the stored value looked up
//! nothing and failed in the Java layer, and passing the bare word `"AES"` invented a
//! constant that does not exist.
//!
//! The two halves are built for different targets and share no code, so this is a copy
//! rather than an import, and [`CONTRACT`] is a literal checked by the tests below: change
//! the table without changing the contract and a test fails instead of a card.
//!
//! The permanent home for this is `cert-common`, which both halves already depend on; see
//! the roadmap item "One source of truth for key types" in the repository readme.

/// The contract with the authority, as `(stored, nxp, jce, len)`.
///
/// Copied verbatim from `CardKeyType::CONTRACT` in `src/applets/desfire/keytypes.rs`.
///
/// `allow(dead_code)`: the table is kept whole, and the tests below are what read it, so
/// that a change on one side shows up as a failing test. It is consumed by production code
/// once the authority can hand a card key to a phone, which is the roadmap item "Per-card
/// key material".
#[allow(dead_code)]
pub const CONTRACT: [(&str, &str, &str, usize); 2] = [
    ("AES", "AES128", "AES", 16),
    ("TKTDES", "THREE_KEY_THREEDES", "DESede", 24),
];

/// A card key type this client is willing to authenticate with.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CardKeyType {
    stored: &'static str,
    nxp: &'static str,
    jce: &'static str,
    length: usize,
}

impl CardKeyType {
    /// Every issuable type, in the order the authority offers them.
    ///
    /// Read by the contract tests, and by the enrollment flow once the authority can hand a
    /// card key to a phone; see the note on [`CONTRACT`].
    #[allow(dead_code)]
    pub const ALL: [CardKeyType; 2] = [
        CardKeyType {
            stored: "AES",
            nxp: "AES128",
            jce: "AES",
            length: 16,
        },
        CardKeyType {
            stored: "TKTDES",
            nxp: "THREE_KEY_THREEDES",
            jce: "DESede",
            length: 24,
        },
    ];

    /// The name stored in `card_keys.keytype`.
    pub fn as_str(&self) -> &'static str {
        self.stored
    }

    /// The `com.nxp.nfclib.KeyType` constant for this type.
    pub fn nxp_key_type(&self) -> &'static str {
        self.nxp
    }

    /// The JCE algorithm name for building a `SecretKeySpec`.
    ///
    /// This is not the same string as [`Self::nxp_key_type`], and it is not always the
    /// same as the stored name either: three-key triple DES is `DESede` to JCE, and
    /// labelling it `AES` makes the key object disagree with the type handed to the tag.
    pub fn jce_algorithm(&self) -> &'static str {
        self.jce
    }

    /// The length in bytes the key material must have.
    pub fn length(&self) -> usize {
        self.length
    }

    /// Read back a stored `keytype`, rejecting anything this client will not do.
    ///
    /// Single DES, two-key triple DES and AES-256 are not issuable by the authority, so
    /// they are not accepted here either; see `is_legacy_key_type` on the authority side.
    #[allow(dead_code)]
    pub fn from_stored(stored: &str) -> Option<CardKeyType> {
        CardKeyType::ALL.into_iter().find(|k| k.as_str() == stored)
    }
}

/// How a key authenticates, as stored in `card_keys.auth`.
///
/// The stored names are already the `IDESFireEV1$AuthType` constants (`Native`, `ISO`,
/// `AES`), but the set is stated here so a value the library would reject is caught in
/// Rust rather than in a Java exception on a tag read.
///
/// The variants are constructed by [`CardKeyAuth::from_stored`] once a card key reaches the
/// phone; until then the tests are what read them, as with [`CONTRACT`].
#[allow(dead_code)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKeyAuth {
    /// Native DESFire authentication.
    Native,
    /// ISO 7816-4 mutual authentication.
    Iso,
    /// AES based authentication used by the newer families.
    Aes,
}

impl CardKeyAuth {
    /// The name stored in `card_keys.auth`, which is also the library constant.
    pub fn as_str(&self) -> &'static str {
        match self {
            CardKeyAuth::Native => "Native",
            CardKeyAuth::Iso => "ISO",
            CardKeyAuth::Aes => "AES",
        }
    }

    /// Read back a stored `auth` column.
    #[allow(dead_code)]
    pub fn from_stored(stored: &str) -> Option<CardKeyAuth> {
        match stored {
            "Native" => Some(CardKeyAuth::Native),
            "ISO" => Some(CardKeyAuth::Iso),
            "AES" => Some(CardKeyAuth::Aes),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The table the client actually uses must equal the contract it was copied from.
    #[test]
    fn the_table_matches_the_contract() {
        assert_eq!(CardKeyType::ALL.len(), CONTRACT.len());
        for k in CardKeyType::ALL {
            let row = CONTRACT
                .iter()
                .find(|r| r.0 == k.as_str())
                .unwrap_or_else(|| panic!("{} missing from CONTRACT", k.as_str()));
            assert_eq!(
                row.1,
                k.nxp_key_type(),
                "library constant for {}",
                k.as_str()
            );
            assert_eq!(row.2, k.jce_algorithm(), "JCE algorithm for {}", k.as_str());
            assert_eq!(row.3, k.length(), "length for {}", k.as_str());
        }
    }

    /// Guards the bug this table exists to prevent: a name `KeyType` does not have.
    #[test]
    fn the_library_names_are_the_real_ones() {
        assert_eq!(
            CardKeyType::from_stored("AES").unwrap().nxp_key_type(),
            "AES128"
        );
        // `AES` reaching `get_static_field` can only fail, which is what the client used
        // to do for every key.
        assert_ne!(
            CardKeyType::from_stored("AES").unwrap().nxp_key_type(),
            "AES"
        );
        assert_eq!(
            CardKeyType::from_stored("TKTDES").unwrap().nxp_key_type(),
            "THREE_KEY_THREEDES"
        );
    }

    /// Two-key triple DES is the suite the authority refuses to issue; the client must
    /// not accept it either, so it cannot be asked for by a stale or hand-edited config.
    #[test]
    fn types_that_are_not_issued_are_not_accepted() {
        for name in [
            "DES",
            "TDES",
            "TWO_KEY_THREEDES",
            "THREEDES",
            "AES256",
            "AES-256",
            "aes",
            "",
        ] {
            assert_eq!(CardKeyType::from_stored(name), None, "{name} accepted");
        }
    }

    #[test]
    fn stored_names_round_trip() {
        for k in CardKeyType::ALL {
            assert_eq!(CardKeyType::from_stored(k.as_str()), Some(k));
        }
    }

    #[test]
    fn auth_names_round_trip() {
        for a in [CardKeyAuth::Native, CardKeyAuth::Iso, CardKeyAuth::Aes] {
            assert_eq!(CardKeyAuth::from_stored(a.as_str()), Some(a));
        }
        assert_eq!(CardKeyAuth::from_stored("native"), None);
        assert_eq!(CardKeyAuth::from_stored("NATIVE"), None);
    }
}
