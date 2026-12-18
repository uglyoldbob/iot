//! Access controls for the web based configuration tool.
//!
//! The configuration tool collects the material that protects an entire public key
//! infrastructure: the hardware security module pins, the database password, the admin
//! credentials and, at the end of the run, the key that decrypts the configuration file it
//! just produced. Everything in this module exists because that material is being handled
//! by a program reachable over a network.
//!
//! The controls implemented here are:
//! - The endpoint is disabled unless deliberately enabled ([`enabled`]).
//! - Requests are refused unless they arrived over TLS ([`transport_is_secure`]).
//! - The run must be authorised with a bootstrap token that only someone with root on the
//!   machine can read ([`Authority`]).
//! - Wizard state lives on the server in a `0600` file tied to one client address, not in a
//!   form field the browser (or an attacker) controls ([`Store`], [`Session`]).
//! - Every state changing request must carry the session's csrf token ([`Session::csrf`]).
//! - Repeated authorization failures lock the address out ([`Store::note_failure`]).
//! - No response may be cached, framed, or sniffed ([`secure_headers`]).

use std::path::PathBuf;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// The environment variable that must be set to a true value for this endpoint to answer at
/// all. It is deliberately opt in: a build of this program sitting in a `cgi-bin` should do
/// nothing until an operator decides to use it.
pub const ENABLE_ENV_VAR: &str = "RUST_IOT_ALLOW_CONSTRUCT_CGI";

/// The environment variable that opts in to trusting the `x-forwarded-proto` header.
///
/// That header is set by the client whenever the operator has not put a TLS terminating
/// proxy in front of this program, and a client will happily claim to be on https while
/// sending plain http. It is therefore only honoured when this variable is set, which is
/// the operator's way of saying "the proxy in front of me strips the real value".
pub const TRUST_PROXY_ENV_VAR: &str = "RUST_IOT_TRUST_PROXY";

/// The environment variable holding the bootstrap token directly.
///
/// [`AUTHORITY_FILE_ENV_VAR`] is preferred: an environment variable of the web server is
/// readable through `/proc/<pid>/environ` by every other process running as the same uid,
/// which is exactly the set of processes that also reach this program.
pub const AUTHORITY_ENV_VAR: &str = "RUST_IOT_CONSTRUCT_TOKEN";

/// The environment variable naming the file that holds the bootstrap token.
pub const AUTHORITY_FILE_ENV_VAR: &str = "RUST_IOT_CONSTRUCT_TOKEN_FILE";

/// The default location of the bootstrap token file.
pub const DEFAULT_AUTHORITY_FILE: &str = "/etc/rust-iot/construct.token";

/// The environment variable overriding the directory wizard sessions are stored in.
pub const STATE_DIR_ENV_VAR: &str = "RUST_IOT_CONSTRUCT_STATE_DIR";

/// The environment variable enabling a `strict-transport-security` header on every response.
///
/// Opt in, because the header is a promise about the whole host for the next year. Set it
/// when this endpoint has the host to itself, and leave it alone when something else on the
/// same name still expects plain http.
pub const HSTS_ENV_VAR: &str = "RUST_IOT_CONSTRUCT_HSTS";

/// How long an enabled `strict-transport-security` header lasts.
const HSTS_MAX_AGE: &str = "max-age=31536000; includeSubDomains";

/// The default session directory. A tmpfs is strongly preferred, so that the pins and
/// passwords collected during a run never reach a disk that might be backed up.
const DEFAULT_STATE_DIR: &str = "/run/rust-iot-construct";

/// The name of the cookie identifying the wizard session.
pub const SESSION_COOKIE: &str = "rust_iot_construct";

/// The name of the form field carrying the bootstrap token.
pub const AUTHORITY_FIELD: &str = "bootstrap_token";

/// The name of the form field carrying the per session csrf token.
pub const CSRF_FIELD: &str = "csrf";

/// The name of the form field carrying the tpm2 master secret.
pub const MASTER_FIELD: &str = "master_secret";

/// How long a wizard session stays usable after its last request.
pub const SESSION_TTL: Duration = Duration::from_secs(10 * 60);

/// How many failed authorization attempts an address gets before being locked out.
const MAX_FAILURES: u32 = 5;

/// How long an address is locked out for.
const LOCKOUT: Duration = Duration::from_secs(15 * 60);

/// Reasons a request is turned away.
#[derive(Debug)]
pub enum Refusal {
    /// The endpoint has not been enabled with [`ENABLE_ENV_VAR`].
    Disabled,
    /// The request did not arrive over tls.
    InsecureTransport,
    /// No bootstrap token has been configured, so nobody can be authorized.
    NoAuthorityConfigured,
    /// The token was missing or wrong.
    Unauthorized,
    /// Too many failed attempts from this address.
    LockedOut(Duration),
    /// The session is missing, expired, or belongs to a different address.
    NoSession,
    /// The request did not carry the session's csrf token.
    BadCsrf,
    /// Another configuration is already in progress from this address.
    AlreadyRunning,
    /// The session store could not be used.
    Store(String),
}

impl Refusal {
    /// The http status to answer with.
    pub fn status(&self) -> u16 {
        match self {
            // A disabled endpoint is indistinguishable from one that was never installed.
            Refusal::Disabled => 404,
            Refusal::InsecureTransport => 403,
            Refusal::NoAuthorityConfigured => 503,
            Refusal::Unauthorized => 401,
            Refusal::LockedOut(_) => 429,
            Refusal::NoSession => 401,
            Refusal::BadCsrf => 403,
            Refusal::AlreadyRunning => 409,
            Refusal::Store(_) => 500,
        }
    }

    /// What to tell the operator. No refusal ever repeats a secret it was given.
    pub fn message(&self) -> String {
        match self {
            Refusal::Disabled => "Not found".to_string(),
            Refusal::InsecureTransport => concat!(
                "The configuration tool only runs over https. It collects the hardware ",
                "security module pins and the key that protects the certificate authority, ",
                "so a plain http request is refused rather than risking them on the wire."
            )
            .to_string(),
            Refusal::NoAuthorityConfigured => format!(
                concat!(
                    "No bootstrap token is configured, so this endpoint cannot authorize ",
                    "anybody. Create one as root:\n\n    ",
                    "head -c 32 /dev/urandom | base64 > {file}\n",
                    "    chown root:<webserver user> {file}\n",
                    "    chmod 0640 {file}\n\n",
                    "then enter that value on the first page, or run the command line ",
                    "configuration tool instead."
                ),
                file = DEFAULT_AUTHORITY_FILE
            ),
            Refusal::Unauthorized => "Incorrect bootstrap token".to_string(),
            Refusal::LockedOut(left) => format!(
                "Too many incorrect bootstrap tokens. Try again in {} minutes.",
                left.as_secs() / 60 + 1
            ),
            Refusal::NoSession => concat!(
                "No configuration session is active for this address. Sessions expire after ",
                "ten minutes without activity; start again from the first page."
            )
            .to_string(),
            Refusal::BadCsrf => concat!(
                "The request did not carry this session's anti-forgery token. Reload the page ",
                "and try again."
            )
            .to_string(),
            Refusal::AlreadyRunning => concat!(
                "A configuration is already being built from this address. Finish it, or wait ",
                "for the session to expire."
            )
            .to_string(),
            Refusal::Store(e) => {
                service::log::error!("Configuration session store unusable: {e}");
                "The server could not store the configuration session. See the service log."
                    .to_string()
            }
        }
    }
}

/// Compare two strings without the running time depending on how much of a prefix matches.
///
/// Both operands are walked to the longer of the two lengths, so the time taken reveals how
/// long the expected value is, but not which part of a guess was right. That is the property
/// that matters here: the values compared are a root owned bootstrap token and a random
/// session token, both far longer than anything worth recovering a prefix of.
///
/// This exists because `ring`'s constant time comparison is deprecated in the version this
/// project uses, and because `==` on a secret is the classic timing oracle.
fn constant_time_eq(expected: &str, presented: &str) -> bool {
    let (expected, presented) = (expected.as_bytes(), presented.as_bytes());
    let longest = expected.len().max(presented.len());
    // A length mismatch is folded into the same accumulator as the byte differences instead of
    // returning early, so a wrong length is not detected sooner than a wrong byte. Note that
    // this deliberately does not use `(len ^ len) as u8`, which would silently cancel out for
    // lengths differing by a multiple of 256.
    let mut difference = u8::from(expected.len() != presented.len());
    for index in 0..longest {
        let a = expected.get(index).copied().unwrap_or_default();
        let b = presented.get(index).copied().unwrap_or_default();
        difference |= a ^ b;
    }
    difference == 0
}

/// Whether a configuration value should be treated as "yes".
fn truthy(value: Option<&str>) -> bool {
    matches!(
        value.map(|v| v.trim().to_ascii_lowercase()).as_deref(),
        Some("1") | Some("on") | Some("true") | Some("yes")
    )
}

/// Whether a value that looks like a boolean reads as true.
pub fn truthy_from(value: Option<&str>) -> bool {
    truthy(value)
}

/// Whether this endpoint has been switched on.
pub fn enabled() -> bool {
    truthy(std::env::var(ENABLE_ENV_VAR).ok().as_deref())
}

/// Decide whether a request arrived over tls, from explicit inputs.
///
/// `cgi_https` is the common gateway interface `HTTPS` variable, `forwarded_proto` the
/// `x-forwarded-proto` header, and `trust_proxy` whether the operator has declared that a
/// proxy in front of this program owns that header.
pub fn transport_secure_from(
    cgi_https: Option<&str>,
    forwarded_proto: Option<&str>,
    trust_proxy: bool,
) -> bool {
    if truthy(cgi_https) {
        return true;
    }
    // Without the opt in, a client supplied header claiming https is ignored entirely.
    if trust_proxy {
        return forwarded_proto
            .map(|p| p.split(',').next().unwrap_or("").trim() == "https")
            .unwrap_or(false);
    }
    false
}

/// Decide whether the current request arrived over tls.
pub fn transport_is_secure(forwarded_proto: Option<&str>) -> bool {
    transport_secure_from(
        std::env::var("HTTPS").ok().as_deref(),
        forwarded_proto,
        truthy(std::env::var(TRUST_PROXY_ENV_VAR).ok().as_deref()),
    )
}

/// The bootstrap token that authorizes a run of the configuration tool.
///
/// Possession of it proves access to the machine as root, which is the authority actually
/// needed to deploy a certificate authority.
pub struct Authority {
    /// The expected token.
    secret: String,
}

impl Authority {
    /// Build an authority from a known token.
    pub fn from_secret(secret: String) -> Self {
        Self { secret }
    }

    /// Load the configured token, preferring a file over the environment.
    ///
    /// [`Refusal::NoAuthorityConfigured`] is returned when neither is set, so that the
    /// endpoint fails closed instead of running unauthenticated.
    pub fn load() -> Result<Self, Refusal> {
        let path = std::env::var(AUTHORITY_FILE_ENV_VAR)
            .unwrap_or_else(|_| DEFAULT_AUTHORITY_FILE.to_string());
        if let Ok(contents) = std::fs::read_to_string(&path) {
            let secret = contents.trim().to_string();
            if !secret.is_empty() {
                return Ok(Self::from_secret(secret));
            }
            service::log::error!("{path} is empty, refusing to run unauthenticated");
            return Err(Refusal::NoAuthorityConfigured);
        }
        if let Ok(secret) = std::env::var(AUTHORITY_ENV_VAR) {
            if !secret.is_empty() {
                service::log::warn!(
                    "{AUTHORITY_ENV_VAR} is set in the web server environment. Every other \
                     process running as the same user can read it through /proc, so prefer \
                     {AUTHORITY_FILE_ENV_VAR} or a dedicated uid for this endpoint."
                );
                return Ok(Self::from_secret(secret));
            }
        }
        Err(Refusal::NoAuthorityConfigured)
    }

    /// Compare a presented token against the expected one.
    pub fn check(&self, presented: Option<&str>) -> bool {
        let Some(presented) = presented else {
            return false;
        };
        constant_time_eq(&self.secret, presented)
    }
}

/// One in progress configuration run.
///
/// The wizard state used to ride along in a hidden form field, which meant the pins and
/// passwords collected so far were handed to the browser on every step, could be edited by
/// the client, and could be replayed. It lives here instead, in a file only this program's
/// user can read.
#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct Session {
    /// Random identifier held by the client in a cookie.
    pub id: String,
    /// Random value that must come back with every state changing request.
    pub csrf: String,
    /// Hashed client address the session is bound to.
    pub source: String,
    /// Unix seconds of the last request, used for expiry.
    pub updated: u64,
    /// Serialized wizard answers.
    pub answers: String,
    /// The tpm2 master secret, entered once and reused at sealing time.
    pub master: Option<String>,
    /// The step the wizard is on, for logging.
    pub step: usize,
}

impl Session {
    /// Start a new session for a client address.
    fn new(source: String) -> Self {
        Self {
            id: random_token(),
            csrf: random_token(),
            source,
            updated: now(),
            answers: String::new(),
            master: None,
            step: 0,
        }
    }

    /// Whether this session has outlived its usefulness.
    fn expired(&self) -> bool {
        now().saturating_sub(self.updated) > SESSION_TTL.as_secs()
    }

    /// Compare a presented csrf token against the one this session was issued.
    pub fn check_csrf(&self, presented: Option<&str>) -> bool {
        let Some(presented) = presented else {
            return false;
        };
        constant_time_eq(&self.csrf, presented)
    }
}

/// The file backed store of wizard sessions.
pub struct Store {
    /// The directory session and lockout files live in.
    dir: PathBuf,
}

impl Store {
    /// Open the store at a chosen directory, creating it so only this user can write it.
    pub fn at(dir: PathBuf) -> Result<Self, Refusal> {
        if let Err(e) = std::fs::create_dir_all(&dir) {
            return Err(Refusal::Store(format!(
                "cannot create {}: {e}",
                dir.display()
            )));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            if let Err(e) = std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)) {
                return Err(Refusal::Store(format!(
                    "cannot secure {}: {e}",
                    dir.display()
                )));
            }
        }
        Ok(Self { dir })
    }

    /// Open the store from the environment.
    ///
    /// A tmpfs is preferred, because sessions hold pins and passwords for the length of the
    /// run.
    pub fn open() -> Result<Self, Refusal> {
        let dir = match std::env::var(STATE_DIR_ENV_VAR) {
            Ok(d) if !d.is_empty() => PathBuf::from(d),
            _ => {
                if std::path::Path::new("/run").is_dir() {
                    PathBuf::from(DEFAULT_STATE_DIR)
                } else {
                    std::env::temp_dir().join("rust-iot-construct")
                }
            }
        };
        Self::at(dir)
    }

    /// The stable, non identifying key for a client address.
    ///
    /// Hashed so that the address never appears in a file name, and so that the session file
    /// cannot be located by guessing an address.
    fn key(source: &str) -> String {
        crate::utility::encode_hex(
            ring::digest::digest(&ring::digest::SHA256, source.as_bytes()).as_ref(),
        )
    }

    /// The file a session is kept in.
    fn session_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.session"))
    }

    /// The file recording failed authorization attempts.
    fn failure_path(&self, key: &str) -> PathBuf {
        self.dir.join(format!("{key}.failures"))
    }

    /// Begin a session, refusing if one is already running for this address.
    pub fn begin(&self, source: &str) -> Result<Session, Refusal> {
        let key = Self::key(source);
        let path = self.session_path(&key);
        // Clear a leftover session whose owner walked away, so a browser crash cannot lock
        // the operator out until the expiry timer happens to run.
        if let Some(existing) = self.load(source) {
            if !existing.expired() {
                return Err(Refusal::AlreadyRunning);
            }
            self.end(source);
        }
        let session = Session::new(key);
        self.write(&session, &path)?;
        Ok(session)
    }

    /// Load the session belonging to a client address, if it is valid.
    pub fn load(&self, source: &str) -> Option<Session> {
        let key = Self::key(source);
        let contents = std::fs::read(self.session_path(&key)).ok()?;
        let session: Session = bincode::deserialize(&contents).ok()?;
        if session.expired() || session.source != key {
            let _ = std::fs::remove_file(self.session_path(&key));
            return None;
        }
        Some(session)
    }

    /// Persist a session, refreshing its expiry.
    pub fn save(&self, session: &mut Session) -> Result<(), Refusal> {
        session.updated = now();
        let path = self.session_path(&session.source);
        self.write(session, &path)
    }

    /// Write a session file privately and atomically.
    fn write(&self, session: &Session, path: &std::path::Path) -> Result<(), Refusal> {
        let data = bincode::serialize(session)
            .map_err(|e| Refusal::Store(format!("cannot serialize session: {e}")))?;
        let tmp = path.with_extension(format!("tmp.{}", std::process::id()));
        {
            let mut opts = std::fs::OpenOptions::new();
            opts.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                opts.mode(0o600);
            }
            use std::io::Write;
            let mut f = opts
                .open(&tmp)
                .map_err(|e| Refusal::Store(format!("cannot create {}: {e}", tmp.display())))?;
            f.write_all(&data)
                .map_err(|e| Refusal::Store(format!("cannot write {}: {e}", tmp.display())))?;
        }
        std::fs::rename(&tmp, path)
            .map_err(|e| Refusal::Store(format!("cannot store session: {e}")))?;
        Ok(())
    }

    /// Destroy a session, called when the wizard finishes or is abandoned.
    pub fn end(&self, source: &str) {
        let key = Self::key(source);
        let _ = std::fs::remove_file(self.session_path(&key));
    }

    /// Whether this address is currently locked out for bad tokens.
    pub fn check_lockout(&self, source: &str) -> Result<(), Refusal> {
        let key = Self::key(source);
        let contents = match std::fs::read_to_string(self.failure_path(&key)) {
            Ok(c) => c,
            Err(_) => return Ok(()),
        };
        let mut lines = contents.lines();
        let count: u32 = lines.next().and_then(|l| l.parse().ok()).unwrap_or(0);
        let when: u64 = lines.next().and_then(|l| l.parse().ok()).unwrap_or(0);
        if count < MAX_FAILURES {
            return Ok(());
        }
        let elapsed = now().saturating_sub(when);
        if elapsed >= LOCKOUT.as_secs() {
            self.clear_failures(source);
            return Ok(());
        }
        Err(Refusal::LockedOut(LOCKOUT - Duration::from_secs(elapsed)))
    }

    /// Record a failed authorization attempt from an address.
    pub fn note_failure(&self, source: &str) {
        let key = Self::key(source);
        let count = self.attempt_count(&key).saturating_add(1);
        let contents = format!("{count}\n{}\n", now());
        let _ = std::fs::write(self.failure_path(&key), contents);
    }

    /// Forget the failures recorded against an address.
    pub fn clear_failures(&self, source: &str) {
        let key = Self::key(source);
        let _ = std::fs::remove_file(self.failure_path(&key));
    }

    /// The number of failures recorded against a hashed address.
    fn attempt_count(&self, key: &str) -> u32 {
        std::fs::read_to_string(self.failure_path(key))
            .ok()
            .and_then(|c| c.lines().next().and_then(|l| l.parse().ok()))
            .unwrap_or(0)
    }

    /// Delete anything left behind by runs that never finished.
    ///
    /// A cgi program only gets a process when it is asked for one, so this is called on the
    /// way past the door rather than from a timer.
    pub fn purge(&self) {
        let Ok(entries) = std::fs::read_dir(&self.dir) else {
            return;
        };
        for entry in entries.flatten() {
            let path = entry.path();
            let Some(name) = path.file_name().map(|n| n.to_string_lossy().into_owned()) else {
                continue;
            };
            if name.contains(".tmp.") {
                if older_than(&path, SESSION_TTL) {
                    let _ = std::fs::remove_file(&path);
                }
            } else if name.ends_with(".failures") {
                if older_than(&path, LOCKOUT * 2) {
                    let _ = std::fs::remove_file(&path);
                }
            } else if name.ends_with(".session") {
                if let Ok(contents) = std::fs::read(&path) {
                    let stale = bincode::deserialize::<Session>(&contents)
                        .map(|s| s.expired())
                        .unwrap_or(true);
                    if stale {
                        let _ = std::fs::remove_file(&path);
                    }
                }
            }
        }
    }
}

/// Whether a file was last modified more than the given period ago.
fn older_than(path: &std::path::Path, age: Duration) -> bool {
    let modified = match std::fs::metadata(path).and_then(|m| m.modified()) {
        Ok(m) => m,
        Err(_) => return false,
    };
    match modified.elapsed() {
        Ok(since) => since > age,
        // A clock in the future is treated as old enough to collect.
        Err(_) => true,
    }
}

/// The current unix time in seconds.
fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or_default()
}

/// A url safe random value, 256 bits of entropy rendered as hex.
fn random_token() -> String {
    let bytes: [u8; 32] = rand::random();
    crate::utility::encode_hex(&bytes)
}

/// Build the value of a `Set-Cookie` header for a session.
///
/// `Secure` means the browser will never send this over plain http, which matters because
/// the session id alone is enough to continue a run. `SameSite=Strict` is the first line of
/// defense against another site forging a step of the wizard.
pub fn session_cookie(id: &str) -> String {
    format!("{SESSION_COOKIE}={id}; Secure; HttpOnly; SameSite=Strict; Path=/")
}

/// Pull a named cookie out of a `Cookie` header value.
pub fn parse_cookie(header: &str, name: &str) -> Option<String> {
    header.split(';').find_map(|part| {
        let (key, value) = part.trim().split_once('=')?;
        (key == name).then(|| value.trim().to_string())
    })
}

/// Add the headers that stop any part of a configuration run being stored, framed, or
/// reinterpreted by the browser or an intervening cache.
///
/// The pages in this wizard contain hardware security module pins and admin credentials, and
/// the final response is the key that unlocks the certificate authority, so `no-store` is
/// not a performance tuning knob here.
pub fn secure_headers(response: &mut cgi::Response) {
    fn insert(response: &mut cgi::Response, name: &'static str, value: &'static str) {
        if let Ok(value) = hyper::header::HeaderValue::from_str(value) {
            response.headers_mut().insert(name, value);
        }
    }
    insert(response, "cache-control", "no-store, no-cache, private");
    insert(response, "pragma", "no-cache");
    insert(response, "referrer-policy", "no-referrer");
    insert(response, "x-frame-options", "DENY");
    insert(response, "x-content-type-options", "nosniff");
    insert(
        response,
        "content-security-policy",
        "default-src 'none'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'",
    );
    if truthy(std::env::var(HSTS_ENV_VAR).ok().as_deref()) {
        insert(response, "strict-transport-security", HSTS_MAX_AGE);
    }
}

/// Whether the value of [`HSTS_ENV_VAR`] turns the header on.
pub fn hsts_enabled(value: Option<&str>) -> bool {
    truthy(value)
}

/// A html response carrying the protective headers.
pub fn html_response(status: u16, body: impl AsRef<str>) -> cgi::Response {
    let mut response = cgi::html_response(status, body.as_ref().to_string());
    secure_headers(&mut response);
    response
}

/// A response turning a refusal away.
pub fn refusal(r: &Refusal) -> cgi::Response {
    html_response(
        r.status(),
        format!(
            "<!DOCTYPE html><html><head><title>Configuration tool</title></head><body><h1>{}</h1><p>{}</p></body></html>",
            r.status(),
            r.message()
        ),
    )
}

/// The finished configuration bundle, offered as a download rather than something the
/// browser may display or keep.
pub fn zip_response(bytes: Vec<u8>) -> cgi::Response {
    let mut response = cgi::binary_response(200, "application/zip", bytes);
    secure_headers(&mut response);
    if let Ok(value) =
        hyper::header::HeaderValue::from_str("attachment; filename=\"rust-iot-configuration.zip\"")
    {
        response.headers_mut().insert("content-disposition", value);
    }
    response
}

/// Attach the session cookie to a response, when a session has just been created.
pub fn with_cookie(mut response: cgi::Response, cookie: Option<&String>) -> cgi::Response {
    if let Some(cookie) = cookie {
        if let Ok(value) = hyper::header::HeaderValue::from_str(cookie) {
            response.headers_mut().append("set-cookie", value);
        }
    }
    response
}
