//! Code related to the optional tpm2 hardware module

use ring::aead::Aad;

#[cfg(feature = "tpm2")]
use tss_esapi::interface_types::session_handles::AuthSession;
#[cfg(feature = "tpm2")]
use tss_esapi::structures::{Auth, CreatePrimaryKeyResult, Private, Public, SensitiveData};

/// The environment variable used to override the tcti used to talk to the tpm2 hardware.
///
/// This is primarily there so that the tpm2 integration tests can be run against a
/// software simulator (swtpm) instead of requiring real hardware. The value uses the
/// same syntax as `TPM2TOOLS_TCTI`, for example `swtpm:host=localhost,port=2321`.
///
/// This variable selects the root of trust for the sealed configuration key, so it is not a
/// harmless tuning knob: whoever runs the tpm it names can open whatever is sealed on it.
/// A tpm reached over a network therefore needs [`ALLOW_REMOTE_TCTI_ENV_VAR`] as well, see
/// [`tpm2_path`].
pub const TCTI_ENV_VAR: &str = "RUST_IOT_TPM2_TCTI";

/// Set to a true value to allow [`TCTI_ENV_VAR`] to name a tpm reached over the network.
///
/// Two things make that worth an explicit decision. A sealed object is encrypted under a
/// key derived from the storage hierarchy of whichever tpm it was sealed on, so sealing to
/// a machine somebody else runs hands them the configuration key; and the authorization
/// value derived from the master secret is presented in a password session, which carries
/// it in the clear rather than under session encryption. A simulator reached over the
/// loopback interface does not cross a trust boundary and does not need this, see
/// [`tcti_is_remote`].
pub const ALLOW_REMOTE_TCTI_ENV_VAR: &str = "RUST_IOT_ALLOW_REMOTE_TCTI";

/// The number of pbkdf2 iterations used to stretch the operator supplied master
/// secret into a tpm2 authorization value.
///
/// Unlike the configuration encryption key, which is derived from 32 bytes of
/// randomly generated material, the master secret is expected to be something a
/// human may type, so it is stretched aggressively.
pub const MASTER_AUTH_ITERATIONS: u32 = 600_000;

/// Length in bytes of the per deployment salt mixed into a new sealed key's master secret.
///
/// Without it the same master secret produces the same authorization value on every
/// installation of this program, because the derivation is otherwise a fixed string plus the
/// name of the configuration. The salt is not secret and is stored beside the sealed key
/// (see [`crate::main_config::salt_file_name`]), it only has to be unique per deployment.
pub const MASTER_SALT_SIZE: usize = 16;

/// Generate the salt a new sealed configuration key is bound to.
pub fn new_master_salt() -> [u8; MASTER_SALT_SIZE] {
    rand::random()
}

/// Whether a value is read as "yes" by the tpm2 module's opt in switches.
fn truthy(value: &str) -> bool {
    matches!(
        value.trim().to_ascii_lowercase().as_str(),
        "1" | "on" | "true" | "yes"
    )
}

/// Decide whether a tcti description names a tpm on another machine.
///
/// Only the simulator and agent style transports name a host at all (`device:/dev/tpmrm0`
/// and the windows tbs backend do not), and a host on the loopback interface is still this
/// machine, which is how the test suite and ci drive swtpm. Everything else is somebody
/// else's hardware as far as a sealed key is concerned.
///
/// A `tabrmd:` address is not caught by this, because the resource manager daemon decides
/// for itself which device it fronts and that choice is in its configuration rather than
/// here. Pointing at a `tabrmd` whose backing tpm is remote is the operator's own setup
/// decision, the same as running on a machine somebody else administers.
pub fn tcti_names_remote_host(tcti: &str) -> bool {
    let lower = tcti.to_ascii_lowercase();
    let Some(after_host) = lower.split("host=").nth(1) else {
        return false;
    };
    // `:` is not a terminator, so that an unbracketed IPv6 host survives intact and can be
    // recognised as loopback below. The port is a separate key in every tcti that takes a
    // host, so nothing follows the address but a delimiter.
    let host = after_host
        .split([',', ';', ' ', '"', '\'', ')'])
        .next()
        .unwrap_or_default()
        .trim_start_matches('[')
        .trim_end_matches(']');
    !matches!(
        host,
        "" | "localhost" | "127.0.0.1" | "::1" | "ip6-localhost"
    )
}

/// Whether [`TCTI_ENV_VAR`] currently points at a tpm on another machine.
pub fn tcti_is_remote() -> bool {
    std::env::var(TCTI_ENV_VAR).is_ok_and(|tcti| tcti_names_remote_host(&tcti))
}

/// Whether the operator has accepted using a tpm reached over the network.
pub fn remote_tcti_allowed() -> bool {
    std::env::var(ALLOW_REMOTE_TCTI_ENV_VAR)
        .map(|v| truthy(&v))
        .unwrap_or_default()
}

/// The largest payload [`Tpm2::seal`] can hand to the tpm in a single object.
///
/// A sealed object keeps its payload in the sensitive area of a keyed hash object. The
/// tpm2 specification limits that area to `MAX_SYM_DATA` bytes, and the tss wrapper will
/// not even build a request for more than this. Real hardware is allowed to implement
/// less: the default (and the limit measured on the Infineon part this suite is run
/// against) is 128 bytes, so data intended to be sealed should stay inside 128 bytes for
/// portability. Anything larger must be split over several objects or, as the
/// configuration key is, replaced by a small fixed size secret that protects a larger
/// blob of software encrypted data.
#[cfg(feature = "tpm2")]
pub const MAX_SEAL_DATA_SIZE: usize = SensitiveData::MAX_SIZE;

/// Errors that can occur while protecting or recovering configuration data.
#[derive(Debug)]
pub enum Error {
    /// The stored data was not written by [`encrypt`]/[`TpmBlob::data`].
    MalformedData,
    /// The data did not decrypt, the supplied secret was wrong or the data was
    /// modified after it was written.
    AuthenticationFailed,
    /// The data was too large to fit in a single tpm2 sealed object.
    #[cfg(feature = "tpm2")]
    DataTooLarge,
    /// The configured tcti was refused, or could not be understood.
    #[cfg(feature = "tpm2")]
    Tcti(String),
    /// The tpm2 hardware could not be initialised or did not accept the request.
    #[cfg(feature = "tpm2")]
    Tpm(tss_esapi::Error),
}

impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Error::MalformedData => write!(f, "protected data is not in a recognizable format"),
            Error::AuthenticationFailed => {
                write!(f, "decryption failed, wrong secret or tampered data")
            }
            #[cfg(feature = "tpm2")]
            Error::DataTooLarge => {
                write!(f, "data is too large for a single tpm2 sealed object")
            }
            #[cfg(feature = "tpm2")]
            Error::Tcti(e) => write!(f, "{e}"),
            #[cfg(feature = "tpm2")]
            Error::Tpm(e) => write!(f, "tpm2 operation failed: {e}"),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(feature = "tpm2")]
impl From<tss_esapi::Error> for Error {
    fn from(value: tss_esapi::Error) -> Self {
        Self::Tpm(value)
    }
}

/// The current on disk format version of encrypted configuration data.
///
/// Version 0 wrote a bare [`AeadEncryptedData`] with no associated data. Version 1 adds
/// the [`MAGIC_V1`] prefix and binds the name of the file the data is stored in into the
/// AEAD, so a ciphertext cannot be moved between configuration files of the same host or
/// rolled back to an older capture without detection.
///
/// Version 2 raises the PBKDF2 work factor to [`ITERATIONS_V2`] and widens the salt from
/// 8 to 16 bytes. 2 048 iterations of HMAC-SHA256 was adequate when the input was a high
/// entropy secret, but the same routine stretches the admin access password for card key
/// material, and against a human guess that is two orders of magnitude too cheap.
/// Version 1 and 0 data is still opened; new writes are version 2.
///
/// Note the direction of that compatibility: an older binary cannot read a version 2
/// file, because it has no magic for it and the version 0 path then fails to
/// deserialise. Upgrading a deployment is one way.
pub const FORMAT_VERSION: u8 = 2;

/// The marker introducing version 1 of the encrypted configuration format.
const MAGIC_V1: &[u8; 4] = b"RTC1";

/// The marker introducing version 2, which raises the work factor and salt size.
const MAGIC_V2: &[u8; 4] = b"RTC2";

/// PBKDF2 iterations used by version 1, which stays readable so existing installations
/// and sealed configurations keep opening.
const ITERATIONS_V1: u32 = 2_048;

/// PBKDF2 iterations for new writes.
///
/// This is the order of magnitude OWASP currently recommends for PBKDF2-HMAC-SHA256.
/// Measured on the slowest target this runs on before it becomes an operational
/// problem, since every one of these hashes is paid at start up.
const ITERATIONS_V2: u32 = 600_000;

/// Represents aead encrypted data
#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct AeadEncryptedData {
    /// The salt for the aead algorithm
    salt: [u8; 8],
    /// The nonce for the aead encryption algorithm
    nonce: [u8; 12],
    /// Encrypted data
    data: Vec<u8>,
}

/// Version 2 of [`AeadEncryptedData`], with a wider salt.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
struct AeadEncryptedDataV2 {
    /// The salt for the aead algorithm
    salt: [u8; 16],
    /// The nonce for the aead encryption algorithm
    nonce: [u8; 12],
    /// Encrypted data
    data: Vec<u8>,
}

/// The associated data used to bind ciphertext to the file it belongs to.
fn associated_data(file_name: &str) -> Vec<u8> {
    let mut aad = MAGIC_V1.to_vec();
    aad.extend_from_slice(file_name.as_bytes());
    aad
}

/// As [`associated_data`], for the version 2 format.
fn associated_data_v2(file_name: &str) -> Vec<u8> {
    let mut aad = MAGIC_V2.to_vec();
    aad.extend_from_slice(file_name.as_bytes());
    aad
}

/// Whether `data` was written by [`encrypt`] rather than being stored in the clear.
///
/// Readers that have to accept both formats (a configuration written before the file name
/// binding existed, or a private key written before keys were encrypted at rest) use this
/// to tell them apart, so that a corrupt or wrongly keyed file is still an error rather
/// than a silent fall back to treating ciphertext as plaintext.
pub fn is_encrypted(data: &[u8]) -> bool {
    data.starts_with(MAGIC_V1) || data.starts_with(MAGIC_V2)
}

/// Resolve [`TCTI_ENV_VAR`] into the address to talk to, refusing an unusable one.
///
/// `Ok(None)` means the operator named no override. A tcti that cannot be parsed, or that
/// names another machine without [`ALLOW_REMOTE_TCTI_ENV_VAR`], is an error rather than a
/// quiet fall back to the default node: silently sealing to different hardware than the
/// operator asked for produces a configuration that looks built and will not open anywhere.
#[cfg(feature = "tpm2")]
fn tcti_from_env() -> Result<Option<tss_esapi::tcti_ldr::TctiNameConf>, Error> {
    use std::str::FromStr;
    let Ok(tcti) = std::env::var(TCTI_ENV_VAR) else {
        return Ok(None);
    };
    if tcti.trim().is_empty() {
        return Ok(None);
    }
    if tcti_names_remote_host(&tcti) {
        if !remote_tcti_allowed() {
            return Err(Error::Tcti(format!(
                "{TCTI_ENV_VAR} names a tpm on another machine, which is refused without \
                 {ALLOW_REMOTE_TCTI_ENV_VAR} being set. A sealed key is only as trustworthy as \
                 the tpm it is sealed on, and the master secret authorization value travels to \
                 it in a password session, which is not encrypted. Either name a local tpm or \
                 device, or set {ALLOW_REMOTE_TCTI_ENV_VAR}=on if you run the machine that \
                 holds it and the path between them is one you trust."
            )));
        }
        service::log::warn!(
            "Sealing and unsealing against the remote tpm named by {TCTI_ENV_VAR}. The master \
             secret authorization value is sent to it in the clear, so the network between \
             this process and that tpm must be trusted or tunneled."
        );
    }
    tss_esapi::tcti_ldr::TctiNameConf::from_str(&tcti)
        .map(Some)
        .map_err(|e| {
            Error::Tcti(format!(
                "{TCTI_ENV_VAR}={tcti} could not be understood: {e}"
            ))
        })
}

/// Retrieve the address of the tpm2 device to use, honouring [`TCTI_ENV_VAR`].
///
/// See [`tcti_from_env`] for the cases that are refused instead of being used.
#[cfg(all(feature = "tpm2", target_os = "linux"))]
pub fn tpm2_path() -> Result<tss_esapi::tcti_ldr::TctiNameConf, Error> {
    use std::str::FromStr;
    if let Some(node) = tcti_from_env()? {
        return Ok(node);
    }
    let node = "/dev/tpmrm0";
    let dc = tss_esapi::tcti_ldr::DeviceConfig::from_str(node).unwrap();

    Ok(tss_esapi::tcti_ldr::TctiNameConf::Device(dc))
}

/// Retrieve the address of the tpm2 device to use, honouring [`TCTI_ENV_VAR`].
///
/// See [`tcti_from_env`] for the cases that are refused instead of being used.
#[cfg(all(feature = "tpm2", target_os = "windows"))]
pub fn tpm2_path() -> Result<tss_esapi::tcti_ldr::TctiNameConf, Error> {
    if let Some(node) = tcti_from_env()? {
        return Ok(node);
    }
    Ok(tss_esapi::tcti_ldr::TctiNameConf::Tbs)
}

/// Whether a tpm appears to exist at the address that is about to be used.
///
/// This exists so that a failure to talk to real hardware can be reported as a failure
/// instead of being mistaken for the absence of hardware. It is a presence test, not a
/// health test.
#[cfg(all(feature = "tpm2", target_os = "linux"))]
pub fn device_present(node: &tss_esapi::tcti_ldr::TctiNameConf) -> bool {
    use tss_esapi::tcti_ldr::TctiNameConf;
    // An explicitly configured tcti is taken at face value. It may name a simulator, a
    // named pipe or an abstract socket that cannot be stat'd, and an operator who configured
    // one means to have a tpm. A tpm on another machine cannot reach here unless the
    // operator opted in to that, see [`tcti_from_env`].
    if std::env::var(TCTI_ENV_VAR).is_ok() {
        return true;
    }
    match node {
        // `DeviceConfig` does not expose its path, and the default is the resource manager
        // node, so test the nodes the default configuration can name.
        TctiNameConf::Device(_) => {
            std::path::Path::new("/dev/tpmrm0").exists()
                || std::path::Path::new("/dev/tpm0").exists()
        }
        _ => false,
    }
}

/// Whether a tpm appears to exist.
///
/// The windows tbs backend has no cheap way to ask whether a tpm is present without trying
/// to use it, so the answer is conservatively false there: a failure keeps the old, lenient
/// behaviour rather than aborting a build on a machine that has no tpm at all. Probing this
/// properly is part of the windows work noted in the readme.
#[cfg(all(feature = "tpm2", not(target_os = "linux")))]
pub fn device_present(_node: &tss_esapi::tcti_ldr::TctiNameConf) -> bool {
    std::env::var(TCTI_ENV_VAR).is_ok()
}

/// Set to a true value to allow a configuration key to be sealed against the tpm hardware
/// alone, with no master secret.
///
/// Hardware only binding still protects against the disk or a backup being copied, but any
/// account that can talk to the tpm can recover the key, which on a shared machine includes
/// every other user of `/dev/tpmrm0`. Requiring the secret by default means the weaker shape
/// has to be chosen deliberately.
pub const ALLOW_NO_MASTER_ENV_VAR: &str = "RUST_IOT_ALLOW_TPM_ONLY_SEAL";

/// Whether the operator has accepted sealing without a master secret.
pub fn master_secret_waived() -> bool {
    std::env::var(ALLOW_NO_MASTER_ENV_VAR)
        .map(|v| truthy(&v))
        .unwrap_or_default()
}

#[allow(dead_code)]
/// Encrypt some data with the specified password, binding the result to `file_name`.
///
/// `file_name` is not secret, it is only the name of the file the returned bytes will be
/// written to, and it must be passed back unchanged to [`decrypt`].
pub fn encrypt(data: &[u8], password: &[u8], file_name: &str) -> Vec<u8> {
    let salt: [u8; 16] = rand::random();
    let mut keydata = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(ITERATIONS_V2).unwrap(),
        &salt,
        password,
        &mut keydata,
    );

    let nonce: [u8; 12] = rand::random();
    let key = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &keydata).unwrap();
    let seal_key = ring::aead::LessSafeKey::new(key);
    let mut in_out = data.to_owned();
    seal_key
        .seal_in_place_append_tag(
            ring::aead::Nonce::assume_unique_for_key(nonce),
            Aad::from(&associated_data_v2(file_name)),
            &mut in_out,
        )
        .unwrap();
    let stuff = AeadEncryptedDataV2 {
        salt,
        nonce,
        data: in_out,
    };
    let mut out = MAGIC_V2.to_vec();
    out.extend_from_slice(&bincode::serialize(&stuff).unwrap());
    out
}

#[allow(dead_code)]
/// Decrypt some encrypted data with the specified password.
///
/// `file_name` must be the same value that was passed to [`encrypt`]; data taken from a
/// different file is rejected. A wrong password or corrupt data results in an [`Err`]
/// rather than a panic, as both are attacker controlled inputs to the configuration
/// loader.
///
/// Version 1 and version 0 data is still opened, at the work factor and salt size it was
/// written with.
pub fn decrypt(edata: Vec<u8>, password: &[u8], file_name: &str) -> Result<Vec<u8>, Error> {
    if edata.starts_with(MAGIC_V2) {
        let stuff: AeadEncryptedDataV2 =
            bincode::deserialize(&edata[MAGIC_V2.len()..]).map_err(|_| Error::MalformedData)?;
        open(
            &stuff.data,
            password,
            &stuff.salt,
            ITERATIONS_V2,
            &stuff.nonce,
            &associated_data_v2(file_name),
        )
    } else if edata.starts_with(MAGIC_V1) {
        let stuff: AeadEncryptedData =
            bincode::deserialize(&edata[MAGIC_V1.len()..]).map_err(|_| Error::MalformedData)?;
        open(
            &stuff.data,
            password,
            &stuff.salt,
            ITERATIONS_V1,
            &stuff.nonce,
            &associated_data(file_name),
        )
    } else {
        // Version 0: a bare AeadEncryptedData sealed with no associated data.
        let stuff: AeadEncryptedData =
            bincode::deserialize(&edata).map_err(|_| Error::MalformedData)?;
        open(
            &stuff.data,
            password,
            &stuff.salt,
            ITERATIONS_V1,
            &stuff.nonce,
            &[],
        )
    }
}

/// Derive the AEAD key from `password` and open `data`.
///
/// `iterations` and `salt` come from the envelope rather than from the constants above,
/// because which work factor a blob was written at is a property of the blob, not of the
/// build that is reading it.
fn open(
    data: &[u8],
    password: &[u8],
    salt: &[u8],
    iterations: u32,
    nonce: &[u8; 12],
    aad: &[u8],
) -> Result<Vec<u8>, Error> {
    let mut keydata = [0; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(iterations).unwrap(),
        salt,
        password,
        &mut keydata,
    );
    let key = ring::aead::UnboundKey::new(&ring::aead::CHACHA20_POLY1305, &keydata)
        .map_err(|_| Error::AuthenticationFailed)?;
    let open_key = ring::aead::LessSafeKey::new(key);
    let mut in_out = data.to_vec();
    open_key
        .open_in_place(
            ring::aead::Nonce::assume_unique_for_key(*nonce),
            Aad::from(aad),
            &mut in_out,
        )
        .map(|d| d.to_vec())
        .map_err(|_| Error::AuthenticationFailed)
}

/// A password, stretched with pbkdf2
#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct Password {
    /// The salt to append to the password in the pbkdf2 algorithm.
    salt: [u8; 16],
    /// Number of iterations for key stretching
    iterations: std::num::NonZeroU32,
    /// The password
    data: Vec<u8>,
}

impl Drop for Password {
    fn drop(&mut self) {
        // The stretched password is used directly as the configuration encryption
        // key, so make sure it does not linger in freed memory.
        use zeroize::Zeroize;
        self.data.zeroize();
    }
}

impl Password {
    #[allow(dead_code)]
    /// Build a new Self
    pub fn build(password: &[u8], iterations: std::num::NonZeroU32) -> Self {
        let salt: [u8; 16] = rand::random();
        let mut pw = Vec::new();
        ring::pbkdf2::derive(
            ring::pbkdf2::PBKDF2_HMAC_SHA256,
            iterations,
            &salt,
            password,
            &mut pw,
        );
        Self {
            salt,
            iterations,
            data: pw,
        }
    }

    #[allow(dead_code)]
    /// Serialize self into data.
    pub fn data(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap()
    }

    #[allow(dead_code)]
    /// Rebuild a Self with the serialized data.
    pub fn rebuild(data: &[u8]) -> Result<Self, Error> {
        bincode::deserialize(data).map_err(|_| Error::MalformedData)
    }

    #[allow(dead_code)]
    /// Retrieve the password
    pub fn password(&self) -> &[u8] {
        &self.data
    }
}

#[cfg(feature = "tpm2")]
/// Stretch an operator supplied master secret into a tpm2 authorization value.
///
/// `salt` must be the value [`new_master_salt`] produced when the key was sealed, which the
/// configuration tool stores in the file named by [`crate::main_config::salt_file_name`].
/// Together with the name of the configuration it is the domain separator that keeps the
/// same master secret from producing the same authorization value on two installations, or
/// for two configurations of one installation. It is not a secret.
pub fn master_auth(name: &str, salt: &[u8], master_secret: &[u8]) -> Result<Auth, Error> {
    if salt.is_empty() {
        // An empty salt would collapse the derivation back to a fixed, installable value.
        return Err(Error::MalformedData);
    }
    let mut context = MASTER_AUTH_V2_CONTEXT.to_vec();
    context.extend_from_slice(name.as_bytes());
    // The name of a configuration never contains a nul, so this cannot be confused with
    // either field running into the next.
    context.push(0);
    context.extend_from_slice(salt);
    pbkdf2_auth(&context, master_secret)
}

#[cfg(feature = "tpm2")]
/// Stretch a master secret the way releases before the per deployment salt existed did.
///
/// A sealed key written by those releases has no salt file beside it, so it can only be
/// opened by reproducing the derivation it used. Kept so that an existing authority still
/// starts; new configurations use [`master_auth`].
pub fn master_auth_legacy(name: &str, master_secret: &[u8]) -> Result<Auth, Error> {
    let mut context = MASTER_AUTH_V1_CONTEXT.to_vec();
    context.extend_from_slice(name.as_bytes());
    pbkdf2_auth(&context, master_secret)
}

/// The domain separator of the pre salt derivation, kept only for [`master_auth_legacy`].
#[cfg(feature = "tpm2")]
const MASTER_AUTH_V1_CONTEXT: &[u8] = b"rust-iot-tpm2-auth:";

/// The domain separator of the derivation used by [`master_auth`].
#[cfg(feature = "tpm2")]
const MASTER_AUTH_V2_CONTEXT: &[u8] = b"rust-iot-tpm2-auth-v2:";

#[cfg(feature = "tpm2")]
/// Run the stretching both derivations share.
///
/// The tpm2 auth value is at most 64 bytes, 32 are produced here.
fn pbkdf2_auth(context: &[u8], master_secret: &[u8]) -> Result<Auth, Error> {
    let mut derived = vec![0u8; 32];
    ring::pbkdf2::derive(
        ring::pbkdf2::PBKDF2_HMAC_SHA256,
        std::num::NonZeroU32::new(MASTER_AUTH_ITERATIONS).unwrap(),
        context,
        master_secret,
        &mut derived,
    );
    let auth = Auth::from_bytes(&derived).map_err(|_| Error::MalformedData);
    use zeroize::Zeroize;
    // Auth keeps its own contents zeroized on drop, but the scratch buffer would
    // otherwise be freed with the derived value still in it.
    derived.zeroize();
    auth
}

#[cfg(feature = "tpm2")]
#[derive(Debug, serde::Deserialize, serde::Serialize)]
/// Represents a blob of data encrypted by tpm2
pub struct TpmBlob {
    /// The encrypted contents of the blob
    data: Vec<u8>,
    /// The public key for the blob
    public: Public,
}

#[cfg(feature = "tpm2")]
impl TpmBlob {
    #[allow(dead_code)]
    /// Serialize self into a vector
    pub fn data(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap()
    }

    #[allow(dead_code)]
    /// Rebuild a Self from a slice.
    ///
    /// The contents of this file are attacker controlled, so malformed data is
    /// reported as an error rather than a panic.
    pub fn rebuild(data: &[u8]) -> Result<Self, Error> {
        bincode::deserialize(data).map_err(|_| Error::MalformedData)
    }
}

#[cfg(feature = "tpm2")]
/// The on disk form of the tpm sealed configuration key.
///
/// This records whether an authorization value is needed to unseal the blob. That flag
/// cannot live inside the sealed data itself (the data is only available after
/// unsealing), and it is deliberately not determined by trial unsealing: a failed auth
/// attempt counts against the tpm dictionary attack counter, so probing would lock the
/// operator out of their own hardware. A wrong flag can therefore only ever cause a
/// failure, never a downgrade.
#[derive(Debug, serde::Deserialize, serde::Serialize)]
pub struct ProtectedKey {
    /// Is an authorization value required to unseal the blob?
    auth_required: bool,
    /// The sealed blob containing the configuration key.
    blob: TpmBlob,
}

#[cfg(feature = "tpm2")]
impl ProtectedKey {
    /// Build a new self from a sealed blob and whether it requires an auth value.
    pub fn new(blob: TpmBlob, auth_required: bool) -> Self {
        Self {
            auth_required,
            blob,
        }
    }

    /// Was this key sealed behind an operator supplied master secret?
    pub fn auth_required(&self) -> bool {
        self.auth_required
    }

    /// Serialize self for storage.
    pub fn data(&self) -> Vec<u8> {
        bincode::serialize(self).unwrap()
    }

    /// Rebuild a self from a slice.
    ///
    /// Older releases wrote a bare [`TpmBlob`] here, which by definition never had an
    /// authorization value, so that format is still accepted.
    pub fn rebuild(data: &[u8]) -> Result<Self, Error> {
        if let Ok(pk) = bincode::deserialize::<Self>(data) {
            return Ok(pk);
        }
        let blob = TpmBlob::rebuild(data)?;
        Ok(Self {
            auth_required: false,
            blob,
        })
    }
}

#[cfg(feature = "tpm2")]
impl From<ProtectedKey> for TpmBlob {
    fn from(value: ProtectedKey) -> Self {
        value.blob
    }
}

#[cfg(feature = "tpm2")]
/// Represents the context for a usable tpm2 device
pub struct Tpm2 {
    /// The tpm2 context, required for tpm2 operations
    context: tss_esapi::Context,
    /// The result of creating a tpm key
    pkr: CreatePrimaryKeyResult,
}

#[cfg(feature = "tpm2")]
impl Tpm2 {
    /// Contruct a new tpm, using the specified node to commmunicate to the tpm hardware
    ///
    /// Any failure to talk to, or set up a useable key on, the hardware is returned as
    /// an error. Callers that merely wish to log the reason and fall back should use
    /// [`Tpm2::open`] instead.
    pub fn new(node: tss_esapi::tcti_ldr::TctiNameConf) -> Result<Self, Error> {
        let mut context = tss_esapi::Context::new(node)?;

        let object_attributes = tss_esapi::attributes::ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            .with_st_clear(false)
            .with_sensitive_data_origin(true)
            .with_user_with_auth(true)
            .with_decrypt(true)
            .with_restricted(true)
            .build()?;

        let primary_pub = tss_esapi::structures::PublicBuilder::new()
            .with_public_algorithm(
                tss_esapi::interface_types::algorithm::PublicAlgorithm::SymCipher,
            )
            .with_name_hashing_algorithm(
                tss_esapi::interface_types::algorithm::HashingAlgorithm::Sha256,
            )
            .with_object_attributes(object_attributes)
            .with_symmetric_cipher_parameters(
                tss_esapi::structures::SymmetricCipherParameters::new(
                    tss_esapi::structures::SymmetricDefinitionObject::AES_128_CFB,
                ),
            )
            .with_symmetric_cipher_unique_identifier(tss_esapi::structures::Digest::default())
            .build()?;

        // This is a deterministic primary key derived from the owner seed, so the same
        // key is produced on every start without having to persist anything.
        let pkr = context.execute_with_nullauth_session(|ctx| {
            ctx.create_primary(
                tss_esapi::interface_types::reserved_handles::Hierarchy::Owner,
                primary_pub,
                None,
                None,
                None,
                None,
            )
        })?;

        Ok(Self { context, pkr })
    }

    /// Construct a new tpm, logging the reason and returning `None` if the hardware is
    /// missing or unusable.
    pub fn open(node: tss_esapi::tcti_ldr::TctiNameConf) -> Option<Self> {
        match Self::new(node) {
            Ok(t) => Some(t),
            Err(e) => {
                service::log::error!("TPM2 unavailable: {e}");
                None
            }
        }
    }

    /// Probe for a tpm while creating a configuration, telling "there is no tpm here" apart
    /// from "there is a tpm and it refused".
    ///
    /// `Ok(None)` means no device exists at all. That is a deployment the operator may
    /// knowingly choose, and the configuration tool has a path for it. `Err` means hardware
    /// is present but could not be initialised: a locked or owner-password-protected
    /// hierarchy, a tcti that will not load, resource exhaustion. Those must never be
    /// treated like the first case, because the fallback for a missing tpm writes the
    /// configuration encryption key to disk in the clear. Collapsing the two turns a broken
    /// tpm into a silent downgrade that looks like a successful build.
    #[allow(dead_code)]
    pub fn probe(node: tss_esapi::tcti_ldr::TctiNameConf) -> Result<Option<Self>, Error> {
        // Decided before the call, because `node` is moved into `new`.
        let present = device_present(&node);
        match Self::new(node) {
            Ok(t) => Ok(Some(t)),
            Err(e) => {
                if present {
                    Err(e)
                } else {
                    Ok(None)
                }
            }
        }
    }

    /// A short description of the physical hardware this object is talking to.
    ///
    /// A sealed key can only be unsealed by the tpm that sealed it, so a configuration
    /// bundle produced on a build machine will never unlock on the machine it is deployed
    /// to. Reporting the manufacturer and firmware at construction time turns that into a
    /// message an operator can check, instead of a failure at the first service start.
    #[allow(dead_code)]
    pub fn fingerprint(&mut self) -> Result<String, Error> {
        use tss_esapi::constants::PropertyTag;
        let manufacturer = self
            .context
            .get_tpm_property(PropertyTag::Manufacturer)?
            .unwrap_or_default();
        let mut vendor = Vec::new();
        for tag in [
            PropertyTag::VendorString1,
            PropertyTag::VendorString2,
            PropertyTag::VendorString3,
            PropertyTag::VendorString4,
        ] {
            if let Some(word) = self.context.get_tpm_property(tag)? {
                // The vendor string is delivered as four big endian words of ascii.
                vendor.extend_from_slice(&word.to_be_bytes());
            }
        }
        let vendor = String::from_utf8_lossy(&vendor).trim_end().to_string();
        let firmware1 = self
            .context
            .get_tpm_property(PropertyTag::FirmwareVersion1)?
            .unwrap_or_default();
        let firmware2 = self
            .context
            .get_tpm_property(PropertyTag::FirmwareVersion2)?
            .unwrap_or_default();
        Ok(format!(
            "manufacturer {manufacturer:#010x}, vendor {vendor:?}, firmware {firmware1:#x}\
             .{firmware2:#x}"
        ))
    }

    #[allow(dead_code)]
    /// Decrypt the given blob with the tpm.
    ///
    /// `auth` must be supplied when the blob was sealed with an authorization value
    /// (see [`Tpm2::seal`]). Without the correct authorization value the tpm refuses to
    /// unseal the data, which is what makes the sealed blob useless to an attacker that
    /// can read the disk and talk to the tpm but does not know the master secret.
    pub fn unseal(&mut self, blob: TpmBlob, auth: Option<&Auth>) -> Result<Vec<u8>, Error> {
        let enc_private = Private::from_bytes(&blob.data).map_err(|_| Error::MalformedData)?;
        let unsealed = self
            .context
            .execute_with_session(Some(AuthSession::Password), |ctx| {
                // When we wish to unseal the data, we must load this object like any other meeting
                // any policy or authValue requirements.
                let sealed_data_object = ctx.load(self.pkr.key_handle, enc_private, blob.public)?;
                if let Some(auth) = auth {
                    ctx.tr_set_auth(sealed_data_object.into(), auth.clone())?;
                }
                let data = ctx.unseal(sealed_data_object.into())?;
                // Do not leave the object loaded in the tpm between calls.
                ctx.flush_context(sealed_data_object.into())?;
                Ok::<_, tss_esapi::Error>(data)
            })?;
        Ok(unsealed.to_vec())
    }

    #[allow(dead_code)]
    /// Ecnrypt some data into a blob, optionally binding it to an authorization value.
    ///
    /// At most [`MAX_SEAL_DATA_SIZE`] bytes can be sealed at a time. Passing more is
    /// rejected with [`Error::DataTooLarge`] instead of being reported as malformed data.
    ///
    /// The tpm may in practice accept less than that limit, see
    /// [`MAX_SEAL_DATA_SIZE`] for the details.
    ///
    /// When `auth` is `Some`, unsealing the resulting blob requires both this tpm and
    /// the authorization value.
    pub fn seal(&mut self, data: &[u8], auth: Option<&Auth>) -> Result<TpmBlob, Error> {
        // A sealed data object is a specialised form of a HMAC key. There are strict requirements for
        // the object attributes and algorithms to signal to the TPM that this is a sealed data object.
        let object_attributes = tss_esapi::attributes::ObjectAttributesBuilder::new()
            .with_fixed_tpm(true)
            .with_fixed_parent(true)
            // The blob is reloaded from disk on every start, so it must survive a
            // tpm restart just like the storage key it hangs from.
            .with_st_clear(false)
            // To access the sealed data we require user auth or policy. If no auth value
            // is supplied below this is a null authValue.
            .with_user_with_auth(true)
            // Must be clear (not set). This is because the sensitive data is
            // input from an external source.
            // For sealed data, none of sign, decrypt or restricted can be set. This indicates
            // the created object is a sealed data object.
            .build()?;

        let key_pub = tss_esapi::structures::PublicBuilder::new()
            // A sealed data object is an HMAC key with a NULL hash scheme.
            .with_public_algorithm(
                tss_esapi::interface_types::algorithm::PublicAlgorithm::KeyedHash,
            )
            .with_name_hashing_algorithm(
                tss_esapi::interface_types::algorithm::HashingAlgorithm::Sha256,
            )
            .with_object_attributes(object_attributes)
            .with_keyed_hash_parameters(tss_esapi::structures::PublicKeyedHashParameters::new(
                tss_esapi::structures::KeyedHashScheme::Null,
            ))
            .with_keyed_hash_unique_identifier(tss_esapi::structures::Digest::default())
            .build()?;

        if data.len() > MAX_SEAL_DATA_SIZE {
            return Err(Error::DataTooLarge);
        }

        let sensitive_data = SensitiveData::from_bytes(data).map_err(Error::Tpm)?;

        let (enc_private, public) = self.context.execute_with_nullauth_session(|ctx| {
            // Create the sealed data object. The encrypted private component is now encrypted and
            // contains our data. Like any other TPM object, to load this we require the public
            // component as well. Both should be persisted for future use.
            ctx.create(
                self.pkr.key_handle,
                key_pub,
                auth.cloned(),
                Some(sensitive_data),
                None,
                None,
            )
            .map(|key| (key.out_private, key.out_public))
        })?;
        Ok(TpmBlob {
            data: enc_private.to_vec(),
            public,
        })
    }
}
