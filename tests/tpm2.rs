#![warn(missing_docs)]
#![allow(unused)]
//! TPM 2.0 (Trusted Platform Module) hardware security testing suite
//!
//! This test module validates TPM 2.0 hardware integration for secure data encryption
//! and decryption operations. The tests cover:
//! - Software-based encryption/decryption fallback when TPM hardware is unavailable
//! - TPM 2.0 hardware-based key generation and data protection
//! - Password-based encryption with TPM-protected key derivation
//! - Hierarchical password protection using both user passwords and TPM-sealed data
//! - TPM blob serialization and deserialization for persistent storage
//! - Cross-session TPM key recovery and data decryption
//!
//! The password based tests always run, the hardware tests are conditional on the
//! "tpm2" feature. To exercise the hardware paths without hardware, point
//! [`tpm2::TCTI_ENV_VAR`] at a simulator, for example
//! `RUST_IOT_TPM2_TCTI=swtpm:host=localhost,port=2321`.
//!
//! `scripts/test-tpm2.sh` runs this suite, setting the tpm2-tss paths the "tpm2" feature
//! needs at build time and at run time so that they do not have to be configured by hand.

#[path = "../src/tpm2.rs"]
mod tpm2;

#[path = "../src/applets/mod.rs"]
mod applets;

#[path = "../src/ca/ca_common.rs"]
mod ca;

#[path = "../src/hsm2.rs"]
mod hsm2;

#[path = "../src/main_config.rs"]
mod main_config;
pub use main_config::MainConfiguration;

#[path = "../src/utility.rs"]
mod utility;

/// Test enumeration for user prompting validation
///
/// This enum demonstrates the userprompt::Prompting derive macro functionality
/// with various enum variant types including unit variants, tuple variants,
/// and struct variants with named fields.
#[allow(dead_code)]
#[derive(Debug, userprompt::Prompting)]
enum TestEnum {
    /// Simple option without associated data
    Option1,
    /// Another simple option
    Option2,
    /// Option with tuple-style fields
    Option3(i8, i16),
    /// Option with struct-style named fields
    Option4 { a: u8, b: u16, c: String },
}

/// Test structure for complex user prompting scenarios
///
/// This struct demonstrates nested prompting capabilities with various field types
/// including enums, optional values, nested structs, and file paths.
#[allow(dead_code)]
#[derive(Debug, userprompt::Prompting)]
struct TestMe {
    /// Test enum field for validation
    e: TestEnum,
    /// Simple numeric field
    bob: u8,
    /// Optional numeric field
    jim: Option<u8>,
    /// Nested struct field
    asdf: TestMe2,
    /// File path field for testing path prompting
    path: std::path::PathBuf,
}

/// Nested test structure for prompting validation
///
/// This struct is used within TestMe to validate nested structure prompting
/// with both required and optional numeric fields.
#[allow(dead_code)]
#[derive(Debug, userprompt::Prompting)]
struct TestMe2 {
    /// Size field with u8 constraint
    size: u8,
    /// Optional number field
    number: Option<u8>,
}

/// Generate some random test data
fn random_data() -> Vec<u8> {
    let mut data: Vec<u8> = vec![0; 1024];
    for e in data.iter_mut() {
        *e = rand::random();
    }
    data
}

/// Generate random data that fits in a single tpm2 sealed object
///
/// The payload of a sealed object lives in the sensitive area of a keyed hash object, so
/// it is capped by [`tpm2::MAX_SEAL_DATA_SIZE`] and by whatever the hardware implements
/// (128 bytes on common parts). The kilobyte blobs used by the aead tests are far too
/// large to seal, so the sealing tests use a payload of their own.
#[cfg(feature = "tpm2")]
fn random_seal_data() -> Vec<u8> {
    let mut data: Vec<u8> = vec![0; 64];
    for e in data.iter_mut() {
        *e = rand::random();
    }
    data
}

/// Test software-based encryption/decryption without TPM hardware
///
/// This validates the password based encryption used for every configuration file,
/// whether or not a tpm is present. It deliberately does not depend on the "tpm2"
/// feature so that it runs in the default test configuration.
#[tokio::test]
async fn non_tpm2() {
    let data = random_data();
    let pw = utility::generate_password(32);

    let a = tpm2::encrypt(&data, pw.as_bytes(), "test-config.toml");
    let plain = tpm2::decrypt(a, pw.as_bytes(), "test-config.toml").expect("Failed to decrypt");
    assert_eq!(plain, data);
}

/// Test that each encryption uses a fresh salt and nonce
///
/// Two encryptions of the same plaintext under the same password must not produce
/// identical ciphertext, and must not reuse a nonce for the same derived key.
#[tokio::test]
async fn non_tpm2_not_deterministic() {
    let data = random_data();
    let pw = utility::generate_password(32);

    let a = tpm2::encrypt(&data, pw.as_bytes(), "test-config.toml");
    let b = tpm2::encrypt(&data, pw.as_bytes(), "test-config.toml");
    assert_ne!(a, b);
}

/// Test that a wrong password is reported rather than causing a panic
///
/// The configuration file is attacker controlled input to the loader, so a wrong
/// password or tampered data must come back as an error.
#[tokio::test]
async fn non_tpm2_wrong_password() {
    let data = random_data();
    let pw = utility::generate_password(32);
    let other = utility::generate_password(32);

    let a = tpm2::encrypt(&data, pw.as_bytes(), "test-config.toml");
    assert!(tpm2::decrypt(a, other.as_bytes(), "test-config.toml").is_err());
}

/// Test that malformed data is reported rather than causing a panic
#[tokio::test]
async fn non_tpm2_malformed() {
    let pw = utility::generate_password(32);
    assert!(tpm2::decrypt(vec![1, 2, 3], pw.as_bytes(), "test-config.toml").is_err());
    assert!(tpm2::decrypt(Vec::new(), pw.as_bytes(), "test-config.toml").is_err());
}

/// Test that tampering with a valid ciphertext is detected
#[tokio::test]
async fn non_tpm2_tampering() {
    let data = random_data();
    let pw = utility::generate_password(32);

    let mut a = tpm2::encrypt(&data, pw.as_bytes(), "test-config.toml");
    // Flip a bit in the encrypted payload, which is at the end of the structure.
    let i = a.len() - 1;
    a[i] ^= 0x40;
    assert!(tpm2::decrypt(a, pw.as_bytes(), "test-config.toml").is_err());
}

/// Test that a ciphertext is bound to the name of the file it was produced for
///
/// This is the property that stops an attacker who can write to the configuration
/// directory from swapping one configuration file for another (for example replacing a
/// hardened config with an older, weaker one captured from the same host), which would
/// otherwise decrypt happily under the same password.
#[tokio::test]
async fn non_tpm2_file_name_binding() {
    let data = random_data();
    let pw = utility::generate_password(32);

    let a = tpm2::encrypt(&data, pw.as_bytes(), "a-config.toml");

    // The same file name works, and gives the original data back.
    assert_eq!(
        tpm2::decrypt(a.clone(), pw.as_bytes(), "a-config.toml").expect("Failed to decrypt"),
        data
    );

    // Any other file name must be rejected, even with the right password.
    assert!(tpm2::decrypt(a.clone(), pw.as_bytes(), "b-config.toml").is_err());
    assert!(tpm2::decrypt(a.clone(), pw.as_bytes(), "").is_err());
    assert!(tpm2::decrypt(a, pw.as_bytes(), "A-config.toml").is_err());
}

/// Mirror of the private `AeadEncryptedData` in `tpm2.rs`.
///
/// `bincode` serializes structs as their fields in declaration order, so this produces
/// byte identical output to the real type, which lets the test write out a version 0
/// file without making the internal format type public.
#[derive(serde::Serialize)]
struct LegacyAeadEncryptedData {
    salt: [u8; 8],
    nonce: [u8; 12],
    data: Vec<u8>,
}

/// Test that the version 2 envelope is self identifying
#[tokio::test]
async fn non_tpm2_format_version() {
    let data = random_data();
    let pw = utility::generate_password(32);

    let a = tpm2::encrypt(&data, pw.as_bytes(), "test-config.toml");
    assert_eq!(tpm2::FORMAT_VERSION, 2);
    assert!(a.starts_with(b"RTC2"));
    assert!(tpm2::is_encrypted(&a));
}

/// Test that files written by version 1 of the format still open.
///
/// Version 1 hashed the password 2 048 times over an 8 byte salt and bound the file name
/// into the AEAD. New writes use a far higher work factor, but an installation that was
/// built back then must keep working without being rebuilt, so the work factor is read
/// from the envelope rather than assumed from the build.
#[tokio::test]
async fn non_tpm2_version_one_format_still_opens() {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

    let data = random_data();
    let pw = utility::generate_password(32);
    let file_name = "v1-config.toml";

    let salt: [u8; 8] = rand::random();
    let nonce: [u8; 12] = rand::random();

    let mut keydata = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(2_048).unwrap(),
        &salt,
        pw.as_bytes(),
        &mut keydata,
    );

    let key = UnboundKey::new(&CHACHA20_POLY1305, &keydata).expect("Failed to build key");
    let sealing = LessSafeKey::new(key);

    let mut aad = b"RTC1".to_vec();
    aad.extend_from_slice(file_name.as_bytes());

    let mut in_out = data.clone();
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&aad),
            &mut in_out,
        )
        .expect("Failed to seal version 1 data");

    let v1 = [
        b"RTC1".as_slice(),
        &bincode::serialize(&LegacyAeadEncryptedData {
            salt,
            nonce,
            data: in_out,
        })
        .expect("Failed to serialize version 1 data"),
    ]
    .concat();

    assert!(tpm2::is_encrypted(&v1));
    assert_eq!(
        tpm2::decrypt(v1.clone(), pw.as_bytes(), file_name)
            .expect("Failed to decrypt version 1 data"),
        data
    );
    // Still bound to its file name.
    assert!(tpm2::decrypt(v1.clone(), pw.as_bytes(), "other.toml").is_err());
    assert!(tpm2::decrypt(v1, b"wrong password", file_name).is_err());
}

/// Test that files written by the previous version of the format (no magic prefix and no
/// associated data) still load, so that an existing deployment can be upgraded in place.
///
/// The bytes below are produced exactly the way the old format was: PBKDF2 over the
/// password with a fresh salt, sealing a [`bincode`] encoded payload with an empty AAD.
#[tokio::test]
async fn non_tpm2_legacy_format() {
    use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, CHACHA20_POLY1305};

    let data = random_data();
    let pw = utility::generate_password(32);

    let salt: [u8; 8] = rand::random();
    let nonce: [u8; 12] = rand::random();

    let mut keydata = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(2048).unwrap(),
        &salt,
        pw.as_bytes(),
        &mut keydata,
    );

    let key = UnboundKey::new(&CHACHA20_POLY1305, &keydata).expect("Failed to build key");
    let sealing = LessSafeKey::new(key);

    let mut in_out = data.clone();
    sealing
        .seal_in_place_append_tag(
            Nonce::assume_unique_for_key(nonce),
            Aad::from(&[] as &[u8]),
            &mut in_out,
        )
        .expect("Failed to seal legacy data");

    let legacy = bincode::serialize(&LegacyAeadEncryptedData {
        salt,
        nonce,
        data: in_out,
    })
    .expect("Failed to serialize legacy data");

    // Legacy bytes must be readable without a file name match, from any file name.
    assert_eq!(
        tpm2::decrypt(legacy.clone(), pw.as_bytes(), "whatever.toml")
            .expect("Failed to decrypt legacy data"),
        data
    );
    assert!(tpm2::decrypt(legacy, b"wrong password", "whatever.toml").is_err());
}

/// Test the password stretching structure round trip
#[tokio::test]
async fn password_round_trip() {
    let pw = utility::generate_password(32);
    let protected = tpm2::Password::build(pw.as_bytes(), std::num::NonZeroU32::new(2048).unwrap());

    let rebuilt =
        tpm2::Password::rebuild(&protected.data()).expect("Failed to rebuild protected password");

    // The salt is persisted alongside the stretched key so the same key is produced.
    assert_eq!(protected.password(), rebuilt.password());
    // Stretching is deterministic for a given salt, so a rebuild of a rebuild matches.
    assert_eq!(
        protected.password(),
        tpm2::Password::rebuild(&protected.data())
            .unwrap()
            .password()
    );
}

/// Test that malformed password data is reported rather than causing a panic
#[tokio::test]
async fn password_malformed() {
    assert!(tpm2::Password::rebuild(&[9, 9, 9]).is_err());
}

/// Test comprehensive TPM 2.0 hardware-based encryption and key management
///
/// This test validates the complete TPM 2.0 workflow for secure data protection:
/// 1. TPM hardware initialization and path discovery
/// 2. Hierarchical password protection (user password + TPM-sealed password)
/// 3. Data encryption using combined password scheme
/// 4. TPM blob serialization for persistent storage
/// 5. Cross-session key recovery and data decryption
/// 6. Multiple decryption attempts to validate consistency
#[tokio::test]
#[cfg(feature = "tpm2")]
async fn tpm2() {
    println!("Running test program");

    // Generate 1024 bytes of random test data to encrypt
    let data = random_data();

    // Generate user-provided password (first layer of security)
    let password = utility::generate_password(32);
    let config: Vec<u8>;
    let tpm_data: tpm2::ProtectedKey;

    // Phase 1: Initial encryption with TPM-protected password
    {
        // Initialize TPM hardware connection
        let mut tpm2_instance = tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused"))
            .expect("TPM2 hardware not found");

        // Generate random 32-byte TPM-protected password (second layer of security)
        let password2: [u8; 32] = rand::random();

        // Build protected password with 2048 iterations for key strengthening
        let protected_password =
            tpm2::Password::build(&password2, std::num::NonZeroU32::new(2048).unwrap());

        // Combine user password with TPM-protected password for encryption
        let password_combined = [password.as_bytes(), protected_password.password()].concat();

        // Encrypt the test data using the combined password
        config = tpm2::encrypt(&data, &password_combined, "test-config.toml");

        // Extract the protected password data for TPM sealing
        let epdata = protected_password.data();

        // Seal the protected password data using TPM hardware
        tpm_data = tpm2::ProtectedKey::new(tpm2_instance.seal(&epdata, None).unwrap(), false);
    }

    // Phase 2: Test blob serialization and cross-session recovery
    {
        // Serialize blob for storage/transmission and rebuild it
        let d = tpm_data.data();
        let e = tpm2::ProtectedKey::rebuild(&d).expect("Failed to rebuild protected key");
        assert!(!e.auth_required());

        // Create new TPM session to simulate cross-session recovery
        let mut tpm2_session = tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused"))
            .expect("TPM2 hardware not found");

        // Unseal the protected password data from TPM
        let epdata = tpm2_session
            .unseal(e.into(), None)
            .expect("Failed to unseal");

        // Rebuild the protected password from unsealed data
        let protected_password =
            tpm2::Password::rebuild(&epdata).expect("Failed to rebuild password");

        // Reconstruct the combined password for decryption
        let password_combined = [password.as_bytes(), protected_password.password()].concat();

        // Decrypt and verify data integrity
        let pconfig = tpm2::decrypt(config.clone(), &password_combined, "test-config.toml")
            .expect("Failed to decrypt");
        assert_eq!(pconfig, data);
    }

    // Phase 3: Final verification with the original sealed key
    {
        // Create another new TPM session for final validation
        let mut tpm2_final = tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused"))
            .expect("TPM2 hardware not found");

        // Decrypt using original TPM blob (not serialized/rebuilt)
        let blob: tpm2::TpmBlob = tpm_data.into();
        let epdata = tpm2_final
            .unseal(blob, None)
            .expect("Failed to unseal original blob");
        let protected_password =
            tpm2::Password::rebuild(&epdata).expect("Failed to rebuild password");
        let password_combined = [password.as_bytes(), protected_password.password()].concat();
        let pconfig = tpm2::decrypt(config, &password_combined, "test-config.toml")
            .expect("Failed to decrypt");
        assert_eq!(pconfig, data);

        println!("TPM2 testing passed");
    }
}

/// Test that a blob sealed with an authorization value cannot be unsealed without it
///
/// This is the property that makes the sealed configuration key useless to an attacker
/// who has copied the disk and can talk to the tpm, but does not know the master secret.
///
/// Note that this only performs a single failed authorization attempt, because failed
/// attempts count against the tpm dictionary attack counter.
#[tokio::test]
#[cfg(feature = "tpm2")]
async fn tpm2_auth_required() {
    let data = random_seal_data();
    let master = utility::generate_password(32);

    // A sealed blob is consumed by `unseal`, so hand out a fresh copy each time.
    fn sealed_copy(blob: &tpm2::TpmBlob) -> tpm2::TpmBlob {
        tpm2::TpmBlob::rebuild(&blob.data()).expect("Failed to rebuild blob")
    }

    let mut tpm =
        tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused")).expect("TPM2 hardware not found");
    let salt = tpm2::new_master_salt();
    let auth =
        tpm2::master_auth("testconfig", &salt, master.as_bytes()).expect("Failed to derive auth");
    let blob = tpm
        .seal(&data, Some(&auth))
        .expect("Failed to seal with auth");
    let auth_required = tpm2::ProtectedKey::new(sealed_copy(&blob), true);
    assert!(auth_required.auth_required());

    // A wrong master secret must be refused. One failed attempt only, see the note above.
    let wrong = tpm2::master_auth("testconfig", &salt, b"not the master secret")
        .expect("Failed to derive auth");
    assert!(tpm.unseal(sealed_copy(&blob), Some(&wrong)).is_err());

    // Without any auth value the tpm must refuse as well.
    assert!(tpm.unseal(sealed_copy(&blob), None).is_err());

    // With the right auth value it works, in a fresh session as at service start.
    let mut tpm2 =
        tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused")).expect("TPM2 hardware not found");
    let unsealed = tpm2
        .unseal(sealed_copy(&blob), Some(&auth))
        .expect("Failed to unseal with auth");
    assert_eq!(unsealed, data);
}

/// Test the properties of the master secret derivation that do not need hardware.
///
/// The salt is what stops the same master secret producing the same authorization value on
/// every installation of this program, so both its effect and its absence are checked here
/// rather than by spending failed authorization attempts against real hardware.
#[tokio::test]
#[cfg(feature = "tpm2")]
async fn tpm2_master_auth_derivation() {
    let master = utility::generate_password(32);
    let salt = tpm2::new_master_salt();
    let other_salt = tpm2::new_master_salt();

    let a = tpm2::master_auth("one", &salt, master.as_bytes()).unwrap();
    let b = tpm2::master_auth("one", &salt, master.as_bytes()).unwrap();
    let c = tpm2::master_auth("two", &salt, master.as_bytes()).unwrap();
    let d = tpm2::master_auth("one", &other_salt, master.as_bytes()).unwrap();

    // Stable for one configuration, so the service can start again tomorrow.
    assert_eq!(a.as_bytes(), b.as_bytes());
    // Different per configuration name...
    assert_ne!(a.as_bytes(), c.as_bytes());
    // ...and per deployment, which is the point of the salt.
    assert_ne!(a.as_bytes(), d.as_bytes());
    // A tpm2 auth value is limited to 64 bytes.
    assert!(a.as_bytes().len() <= 64);

    // The pre salt derivation must keep producing what it produced, or an existing sealed key
    // would stop opening. It is pinned to a value no other installation shares only by name.
    let legacy = tpm2::master_auth_legacy("one", master.as_bytes()).unwrap();
    let legacy_again = tpm2::master_auth_legacy("one", master.as_bytes()).unwrap();
    assert_eq!(legacy.as_bytes(), legacy_again.as_bytes());
    assert_ne!(legacy.as_bytes(), a.as_bytes());
    assert_ne!(
        legacy.as_bytes(),
        tpm2::master_auth_legacy("two", master.as_bytes())
            .unwrap()
            .as_bytes()
    );

    // An empty salt would collapse the derivation back to a fixed value, so it is refused
    // rather than silently used.
    assert!(tpm2::master_auth("one", b"", master.as_bytes()).is_err());

    // Two random salts differ, otherwise the salt buys nothing.
    assert_ne!(salt.as_slice(), tpm2::new_master_salt().as_slice());
}

/// Test which tcti descriptions are treated as a tpm on another machine.
///
/// A sealed key is only as trustworthy as the tpm it is sealed on, so this classification is
/// what decides whether [`tpm2::TCTI_ENV_VAR`] is accepted on its own or needs the opt in.
#[tokio::test]
async fn tcti_remote_classification() {
    // The forms the test suite and ci actually use.
    assert!(!tpm2::tcti_names_remote_host(
        "swtpm:host=localhost,port=2321"
    ));
    assert!(!tpm2::tcti_names_remote_host(
        "mssim:host=127.0.0.1,port=2321"
    ));
    assert!(!tpm2::tcti_names_remote_host("mssim:host=::1,port=2321"));
    assert!(!tpm2::tcti_names_remote_host("swtpm:path=/tmp/swtpm/sock"));
    assert!(!tpm2::tcti_names_remote_host("device:/dev/tpmrm0"));
    assert!(!tpm2::tcti_names_remote_host("mssim"));

    // Somebody else's hardware.
    assert!(tpm2::tcti_names_remote_host(
        "mssim:host=192.168.1.5,port=2321"
    ));
    assert!(tpm2::tcti_names_remote_host(
        "swtpm:host=tpm.internal.example,port=2321"
    ));
    assert!(tpm2::tcti_names_remote_host(
        "MSSIM:HOST=Attackers.Box,port=2321"
    ));
    assert!(tpm2::tcti_names_remote_host(
        "mssim:host=[2001:db8::5],port=2321"
    ));
    // Loopback in brackets is still loopback.
    assert!(!tpm2::tcti_names_remote_host("mssim:host=[::1],port=2321"));
}

/// Test the rules the master secret file is held to.
///
/// The file replaced an environment variable precisely because an environment variable of a
/// running process leaks to every other process of that uid, to every child process, and to
/// unit files and container metadata. Those gains are only real if a file the wrong account
/// can read is refused rather than used.
#[tokio::test]
#[cfg(unix)]
async fn master_key_file_rules() {
    use main_config::{public_test_master_key, read_master_key_file_at, MasterKeyFile};
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::tempdir().expect("Failed to make a temporary directory");

    // Nothing configured is not the same as something wrong.
    assert!(matches!(
        read_master_key_file_at(&dir.path().join("absent"), false),
        MasterKeyFile::Absent
    ));

    // A path named by the operator that is not there is a typo, and must not be answered as
    // though nobody had asked for a secret.
    match read_master_key_file_at(&dir.path().join("misspelt"), true) {
        MasterKeyFile::Unusable(reason) => assert!(
            reason.contains("does not exist"),
            "the refusal must name the problem: {reason}"
        ),
        other => panic!("A named path that does not exist must be refused, got {other:?}"),
    }

    let good = dir.path().join("master.key");
    std::fs::write(&good, b"a secret worth keeping\n").unwrap();
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();
    match read_master_key_file_at(&good, true) {
        MasterKeyFile::Present(secret) => {
            // The newline `echo` adds must not become part of the secret.
            assert_eq!(secret.as_slice(), b"a secret worth keeping");
        }
        other => panic!("Expected the secret to be read, got {other:?}"),
    }

    // Anything a second account could read is refused, saying why.
    for mode in [0o644u32, 0o640, 0o606, 0o666] {
        std::fs::set_permissions(&good, std::fs::Permissions::from_mode(mode)).unwrap();
        match read_master_key_file_at(&good, true) {
            MasterKeyFile::Unusable(reason) => {
                assert!(
                    reason.contains("chmod 0600"),
                    "The refusal for mode {mode:04o} must tell the operator what to do: {reason}"
                );
            }
            other => panic!("A file readable as {mode:04o} must not be used, got {other:?}"),
        }
    }
    std::fs::set_permissions(&good, std::fs::Permissions::from_mode(0o600)).unwrap();

    // An empty file is a mistake, not a decision to run with no secret.
    let empty = dir.path().join("empty.key");
    std::fs::write(&empty, b"\n").unwrap();
    std::fs::set_permissions(&empty, std::fs::Permissions::from_mode(0o600)).unwrap();
    assert!(matches!(
        read_master_key_file_at(&empty, true),
        MasterKeyFile::Unusable(_)
    ));

    // The throwaway values published in this repository are recognized.
    assert!(public_test_master_key(
        b"cargo test only, not a real secret"
    ));
    assert!(!public_test_master_key(b"a secret worth keeping"));
}

/// Test that the legacy bare [`tpm2::TpmBlob`] file format is still readable, and is
/// treated as not requiring an authorization value.
#[tokio::test]
#[cfg(feature = "tpm2")]
async fn tpm2_legacy_protected_key_format() {
    let data = random_seal_data();
    let mut tpm =
        tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused")).expect("TPM2 hardware not found");
    let blob = tpm.seal(&data, None).expect("Failed to seal");
    let legacy = blob.data();

    let pk = tpm2::ProtectedKey::rebuild(&legacy).expect("Failed to read legacy format");
    assert!(!pk.auth_required());

    let mut tpm2 =
        tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused")).expect("TPM2 hardware not found");
    let blob: tpm2::TpmBlob = pk.into();
    assert_eq!(tpm2.unseal(blob, None).unwrap(), data);
}

/// Test that malformed sealed key files are reported rather than causing a panic
#[tokio::test]
#[cfg(feature = "tpm2")]
async fn tpm2_malformed_protected_key() {
    assert!(tpm2::ProtectedKey::rebuild(&[7, 7, 7]).is_err());
    assert!(tpm2::TpmBlob::rebuild(&[7, 7, 7]).is_err());
}

/// Test that a payload too large for a tpm2 sealed object is reported as too large
/// rather than as malformed data, and that a payload which fits survives a round trip.
#[tokio::test]
#[cfg(feature = "tpm2")]
async fn tpm2_seal_data_too_large() {
    let mut tpm =
        tpm2::Tpm2::new(tpm2::tpm2_path().expect("tcti refused")).expect("TPM2 hardware not found");

    // Over the limit the request is rejected before the tpm is asked anything, and the
    // failure must say so rather than blaming the format of data that was never written.
    let too_big = vec![0u8; tpm2::MAX_SEAL_DATA_SIZE + 1];
    assert!(matches!(
        tpm.seal(&too_big, None),
        Err(tpm2::Error::DataTooLarge)
    ));

    let data = random_seal_data();
    let blob = tpm.seal(&data, None).expect("Failed to seal");
    assert_eq!(
        tpm.unseal(blob, None).expect("Failed to unseal"),
        data,
        "Sealed data did not survive the round trip"
    );
}

/// Test that the payload the authority really seals still fits in a tpm2 sealed object
///
/// The sealed value is a stretched password, and it is the only thing this code base puts
/// in a sealed object. `MAX_SYM_DATA` defaults to 128 bytes in the tpm2 specification and
/// hardware is not required to implement more (the hardware this suite was run against
/// rejects 129 bytes), so growing the serialized form past that would only fail at
/// service start with an opaque tpm size error. It is checked here because the check
/// needs no tpm at all.
#[tokio::test]
async fn sealed_password_fits_the_tpm_seal_limit() {
    let password = tpm2::Password::build(&random_data(), std::num::NonZeroU32::new(2048).unwrap());
    let sealed = password.data();
    assert!(
        sealed.len() <= 128,
        "A sealed password is {} bytes, which will not fit in a tpm2 sealed object",
        sealed.len()
    );
}
