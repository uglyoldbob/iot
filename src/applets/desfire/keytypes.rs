//! The key types this installation is willing to put on a card.
//!
//! Two spellings of the same idea meet in this project and used to drift. The authority
//! stores `AES` and `TKTDES` in `card_keys.keytype`, because that is what the admin form
//! posts and what the rows already hold. The Android client has to name a constant of
//! `com.nxp.nfclib.KeyType`, which offers exactly `THREEDES`, `TWO_KEY_THREEDES`,
//! `THREE_KEY_THREEDES`, `AES128`, `AES256` and `UNKNOWN` — neither of the strings the
//! authority stores. Handing `KeyType` the stored value looked up nothing and failed in
//! the Java layer, and there was nothing in the middle saying which length goes with
//! which name.
//!
//! Everything the two halves need to agree on is therefore stated once here: the stored
//! name, the library constant, the key length, and the authentication schemes. The client
//! mirrors this table and [`contract`] is the text both sides are checked against.
//!
//! The permanent home for this is `cert-common`, which both halves already depend on. It
//! lives here until that crate can be changed, which is a separate repository.

/// A card key type this installation issues.
///
/// Single DES and two-key triple DES are deliberately absent even though DESFire hardware
/// speaks them; see [`is_legacy_key_type`].
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardKeyType {
    /// AES-128, the modern DESFire default.
    Aes128,
    /// Three-key triple DES, 24 bytes. Kept for cards and readers that cannot do AES.
    ThreeKeyTripleDes,
}

impl CardKeyType {
    /// Every issuable type, in the order the admin form should offer them.
    pub const ALL: [CardKeyType; 2] = [CardKeyType::Aes128, CardKeyType::ThreeKeyTripleDes];

    /// The name stored in `card_keys.keytype`.
    pub fn as_str(&self) -> &'static str {
        match self {
            CardKeyType::Aes128 => "AES",
            CardKeyType::ThreeKeyTripleDes => "TKTDES",
        }
    }

    /// The `com.nxp.nfclib.KeyType` constant the client must select for this type.
    ///
    /// Note that the library spells three-key triple DES `THREE_KEY_THREEDES` and also
    /// offers a separate `THREEDES`; picking the wrong one silently changes the cipher.
    pub fn nxp_key_type(&self) -> &'static str {
        match self {
            CardKeyType::Aes128 => "AES128",
            CardKeyType::ThreeKeyTripleDes => "THREE_KEY_THREEDES",
        }
    }

    /// The JCE algorithm name for building a `SecretKeySpec`.
    pub fn jce_algorithm(&self) -> &'static str {
        match self {
            CardKeyType::Aes128 => "AES",
            CardKeyType::ThreeKeyTripleDes => "DESede",
        }
    }

    /// The length in bytes of the key material.
    pub fn length(&self) -> usize {
        match self {
            CardKeyType::Aes128 => 16,
            CardKeyType::ThreeKeyTripleDes => 24,
        }
    }

    /// Read back a stored `keytype` column.
    pub fn from_stored(stored: &str) -> Option<CardKeyType> {
        CardKeyType::ALL.into_iter().find(|k| k.as_str() == stored)
    }

    /// A name for operators, used in the admin form and in warnings.
    pub fn display(&self) -> &'static str {
        match self {
            CardKeyType::Aes128 => "AES-128",
            CardKeyType::ThreeKeyTripleDes => "Three-key triple DES",
        }
    }
}

/// How a key authenticates, as stored in `card_keys.auth`.
///
/// These are already the `com.nxp.nfclib.desfire.IDESFireEV1$AuthType` constant names
/// (`Native`, `ISO`, `AES`), so no translation is needed, but the set is stated here so
/// the client can refuse a value the library would reject.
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

    /// Read back a stored `auth` column, or a value posted by the admin form.
    pub fn from_stored(stored: &str) -> Option<CardKeyAuth> {
        match stored {
            "Native" => Some(CardKeyAuth::Native),
            "ISO" => Some(CardKeyAuth::Iso),
            "AES" => Some(CardKeyAuth::Aes),
            _ => None,
        }
    }
}

/// The length in bytes a card key of the given stored type must have.
///
/// `None` means the type is not one this code is willing to create. The type string arrives
/// straight from a POST form, so it cannot be taken to name a real key type.
pub fn card_key_length(key_type: &str) -> Option<usize> {
    CardKeyType::from_stored(key_type).map(|k| k.length())
}

/// Whether a key type that is no longer creatable is still stored.
///
/// Used to keep historical rows readable while making it visible that they should be
/// replaced. DES has 56 effective bits and two-key triple DES has 112 with a
/// meet-in-the-middle attack that halves the work, so a card issued under either can be
/// recovered by someone who can afford the computation, and the whole fleet carrying
/// that application key falls with it.
pub fn is_legacy_key_type(key_type: &str) -> bool {
    matches!(key_type, "DES" | "TDES" | "TWO_KEY_THREEDES")
}

/// The contract the client and the authority must agree on, as `(stored, nxp, jce, len)`.
///
/// The Android client carries a copy of this table and a test asserting it has not drifted;
/// the two are built for different targets and share no code, so the copy is checked
/// against a literal rather than against this module.
pub const CONTRACT: [(&str, &str, &str, usize); 2] = [
    ("AES", "AES128", "AES", 16),
    ("TKTDES", "THREE_KEY_THREEDES", "DESede", 24),
];

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_contract_matches_the_issuable_types() {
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

    #[test]
    fn stored_names_round_trip() {
        for k in CardKeyType::ALL {
            assert_eq!(CardKeyType::from_stored(k.as_str()), Some(k));
        }
        assert_eq!(CardKeyType::from_stored("AES-256"), None);
        assert_eq!(CardKeyType::from_stored(""), None);
    }

    #[test]
    fn lengths_agree_with_the_helper() {
        assert_eq!(card_key_length("AES"), Some(16));
        assert_eq!(card_key_length("TKTDES"), Some(24));
        assert_eq!(card_key_length("DES"), None);
        assert_eq!(card_key_length("TWO_KEY_THREEDES"), None);
    }

    #[test]
    fn the_library_names_it_will_accept_are_the_real_ones() {
        // Guard against inventing a constant `KeyType` does not have, which is what
        // `AES` was when it reached `get_static_field` in the client.
        assert_eq!(CardKeyType::Aes128.nxp_key_type(), "AES128");
        assert_ne!(CardKeyType::Aes128.nxp_key_type(), "AES");
        assert_eq!(
            CardKeyType::ThreeKeyTripleDes.nxp_key_type(),
            "THREE_KEY_THREEDES"
        );
    }

    #[test]
    fn auth_names_round_trip() {
        for a in [CardKeyAuth::Native, CardKeyAuth::Iso, CardKeyAuth::Aes] {
            assert_eq!(CardKeyAuth::from_stored(a.as_str()), Some(a));
        }
        assert_eq!(CardKeyAuth::from_stored("native"), None);
    }
}
