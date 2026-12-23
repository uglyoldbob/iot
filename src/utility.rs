//! A collection of random utility functions and structures

use std::{collections::HashMap, convert::Infallible, sync::Arc};

use crate::{ca::SimplifiedPkiConfigurationEnum, main_config::PageDelivery};

/// Decode a hex string to a vec of bytes
///
/// The input comes from request parameters, so anything it is not able to represent is
/// reported as an error rather than indexed into. An odd number of characters and
/// non-character boundaries in multibyte input both used to panic here.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, std::num::ParseIntError> {
    // `from_str_radix` on an empty string is an `Empty` error, which is the natural way to
    // produce one of these without reaching for an unstable constructor.
    let pairs: Vec<&str> = if s.len() % 2 == 0 {
        s.as_bytes()
            .chunks(2)
            .map(|pair| std::str::from_utf8(pair).unwrap_or(""))
            .collect()
    } else {
        Vec::new()
    };
    pairs.iter().map(|p| u8::from_str_radix(p, 16)).collect()
}

/// Compare a secret against a value an attacker supplied, without leaking which prefix
/// matched through timing.
///
/// Both operands are walked to the longer of the two lengths. The length itself is folded
/// into the accumulator rather than returned early, so a wrong length is not detected sooner
/// than a wrong byte.
pub fn constant_time_eq(expected: &str, presented: &str) -> bool {
    let (expected, presented) = (expected.as_bytes(), presented.as_bytes());
    let longest = expected.len().max(presented.len());
    let mut difference = u8::from(expected.len() != presented.len());
    for index in 0..longest {
        let a = expected.get(index).copied().unwrap_or_default();
        let b = presented.get(index).copied().unwrap_or_default();
        difference |= a ^ b;
    }
    difference == 0
}

/// Escape text destined for an html element.
///
/// The `html` crate this program renders with writes element text and attribute values out
/// verbatim, so every string that did not come from a literal in this repository has to be
/// escaped by the caller before it reaches the page. Customer supplied certificate subjects,
/// names and rejection reasons all land on the operator's dashboard.
pub fn escape_html(s: &str) -> String {
    html_escape::encode_text(s).into_owned()
}

/// Escape a value destined for a double quoted html attribute.
pub fn escape_html_attr(s: &str) -> String {
    html_escape::encode_double_quoted_attribute(s).into_owned()
}

/// Endpoints that change the state of an authority, matched by the tail of their url.
///
/// Routes are registered per authority (`/pki/{name}/ca/request_sign.rs` as well as
/// `/ca/request_sign.rs`), so the tail is the stable part to test against. Anything that
/// signs, rejects, revokes, enrolls or installs is here; read only pages are not, because
/// refusing a stale bookmark on those is a worse outcome than the marginal risk.
pub const MUTATING_URL_TAILS: &[&str] = &[
    "ca/request_sign.rs",
    "ca/request_reject.rs",
    "ca/revoke_cert.rs",
    "ca/refresh_certificate_search.rs",
    "ca/submit_request.rs",
    "ca/register_android.rs",
    "ca/get_admin.rs",
];

/// The `action` parameters the cgi front end uses for the same set of operations.
pub const MUTATING_ACTIONS: &[&str] = &[
    "request_sign",
    "request_reject",
    "revoke_cert",
    "refresh_certificate_search",
    "submit_request",
    "register_android",
    "add_applet",
    // The applet pages perform their state changes through this action, dispatching on a
    // nested step, so the whole action has to be treated as state changing. Browsing an
    // applet always starts from the authority's own dashboard, which is same origin.
    "view_applet",
];

/// Whether a url addresses one of the state changing endpoints.
pub fn is_mutating_url(path: &str) -> bool {
    MUTATING_URL_TAILS.iter().any(|tail| path.ends_with(tail))
}

/// Whether a cgi `action` parameter addresses one of the state changing endpoints.
pub fn is_mutating_action(action: &str) -> bool {
    MUTATING_ACTIONS.contains(&action)
}

/// Decide whether a state changing request was made by a browser on behalf of another site.
///
/// Authorization here is the client certificate the browser holds, which is exactly the
/// ambient credential a page from another site would try to borrow, and which `same-site`
/// cookie rules do not constrain. The evidence a browser supplies is trustworthy because
/// script cannot forge it:
///
/// * `Sec-Fetch-Site` is set by the browser on every request it makes. Only requests that
///   genuinely start at this site, or start with no referring context at all (a bookmark or
///   a typed address), may change state.
/// * Where that header is absent, `Origin` still says which site a form submission came
///   from, and it has to name the host the request was addressed to.
///
/// A request carrying neither was not made by a browser. The android application, the card
/// tooling and command line clients present their own certificate to make their own
/// request, which is not something an attacker can induce from a page, so they are allowed
/// through. Note that this guards against a foreign site driving a victim's browser; an
/// attacker who already controls a same site origin, or a script injection on these pages,
/// would need request signing as well.
pub fn cross_site_state_change(
    sec_fetch_site: Option<&str>,
    origin: Option<&str>,
    host: Option<&str>,
) -> bool {
    if let Some(site) = sec_fetch_site {
        return !matches!(
            site.trim().to_ascii_lowercase().as_str(),
            "same-origin" | "same-site" | "none"
        );
    }
    let Some(origin) = origin else {
        // No browser fingerprint at all: a non browser client.
        return false;
    };
    let Some(origin_host) = origin_authority(origin) else {
        // An Origin the code cannot parse is not one a browser sent for this site.
        return true;
    };
    match host {
        Some(host) => !authority_eq(&origin_host, host.trim()),
        None => true,
    }
}

/// Extract the host[:port] part of an `Origin` header value.
fn origin_authority(origin: &str) -> Option<String> {
    let origin = origin.trim();
    if origin == "null" || origin.is_empty() {
        return None;
    }
    let (_, rest) = origin.split_once("://")?;
    let authority = rest.split(['/', '?', '#']).next().unwrap_or(rest);
    if authority.is_empty() {
        return None;
    }
    Some(authority.to_ascii_lowercase())
}

/// Compare two host[:port] authorities, treating an explicit default port as absent.
fn authority_eq(origin: &str, host: &str) -> bool {
    let host = host.to_ascii_lowercase();
    if origin == host {
        return true;
    }
    // A proxy may present the public name without the port the browser typed, or the other
    // way round, so compare the host and only require the ports to agree when both are
    // stated explicitly.
    let (oh, op) = split_authority(origin);
    let (hh, hp) = split_authority(&host);
    if oh != hh {
        return false;
    }
    match (op, hp) {
        (Some(a), Some(b)) => a == b,
        _ => true,
    }
}

/// Split a `host[:port]` authority, ignoring a port that is not numeric so that a bare
/// ipv6 address keeps working.
fn split_authority(authority: &str) -> (&str, Option<&str>) {
    match authority.rsplit_once(':') {
        Some((host, port))
            if !port.is_empty()
                && port.chars().all(|c| c.is_ascii_digit())
                && !host.contains(']') =>
        {
            (host, Some(port))
        }
        _ => (authority, None),
    }
}

/// Build a base64 encoded toml string from an object
pub fn build_toml_string(doc: impl serde::Serialize) -> String {
    use base64::Engine;
    let c = toml::to_string(&doc).unwrap();
    base64::prelude::BASE64_STANDARD_NO_PAD.encode(c)
}

/// Decode an object from the output of `build_toml_string`
pub fn decode_toml_string<T: serde::de::DeserializeOwned>(v: &str) -> Option<T> {
    use base64::Engine;
    let d = base64::prelude::BASE64_STANDARD_NO_PAD.decode(v).ok()?;
    let d = String::from_utf8(d).ok()?;
    toml::from_str::<T>(&d).ok()
}

/// Encode a vec of bytes to a hex string with no separators
pub fn encode_hex(d: &[u8]) -> String {
    let serhex: Vec<String> = d.iter().map(|e| format!("{:02x}", e)).collect();
    serhex.join("")
}

/// Encode a vec of bytes to a hex string with no : seperator
pub fn display_hex(d: &[u8]) -> String {
    let serhex: Vec<String> = d.iter().map(|e| format!("{:02x}", e)).collect();
    serhex.join(":")
}

/// Generate a password of the specified length
pub fn generate_password(len: usize) -> String {
    use rand::Rng;
    /// The characters to pick from for a randomly generated password
    const CHARSET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ\
                            abcdefghijklmnopqrstuvwxyz\
                            0123456789\
                            `~!@#$%^&*()-_=+[]{}\\|;:'\",<.>/?";
    let mut rng = rand::thread_rng();
    (0..len)
        .map(|_| {
            let idx = rng.gen_range(0..CHARSET.len());
            CHARSET[idx] as char
        })
        .collect()
}

/// Create a file that is going to hold secret key material.
///
/// The permissions are applied atomically as part of the creation rather than with a
/// follow up chmod, and the call fails if the file already exists. This closes two
/// problems with `File::create` followed by an optional `set_owner`:
/// * the file is briefly world readable while it holds the key.
/// * if the caller did not ask for ownership to be changed the file was left at the
///   ambient umask, which is commonly world readable.
///
/// Note that a restrictive umask can only remove permissions from `mode`.
pub async fn create_private_file(
    path: &std::path::Path,
) -> Result<tokio::fs::File, std::io::Error> {
    let mut opts = tokio::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    opts.open(path).await
}

/// Build the message for a failed [`create_private_file`].
///
/// A file that is already present is the common case and has a specific meaning for the
/// callers, so it gets `already_exists` rather than a raw io error.
pub fn private_file_error(
    path: &std::path::Path,
    e: &std::io::Error,
    already_exists: &str,
) -> String {
    if e.kind() == std::io::ErrorKind::AlreadyExists {
        already_exists.to_string()
    } else {
        format!("Failed to create {}: {e}", path.display())
    }
}

/// Hash and convert to der format
pub fn rsa_sha256(hash: &[u8]) -> Vec<u8> {
    let mut hash = hash.to_vec();
    // convert to der format, indicating sha-256 hash present
    let mut der_hash = vec![
        0x30, 0x31, 0x30, 0x0D, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        0x05, 0x00, 0x04, 0x20,
    ];
    der_hash.append(&mut hash);
    der_hash
}

/// apply pkcs1.5 padding to pkcs1 hash, suitable for signing.
/// # Arguments
/// * total_size - Size in bits
/// * hash - The hash needs to be in der format.
pub fn pkcs15_sha256(total_size: usize, hash: &[u8]) -> Vec<u8> {
    // convert to der format, indicating sha-256 hash present
    let mut der_hash = rsa_sha256(hash);

    let plen = total_size - der_hash.len() - 3;
    let mut p = vec![0xff; plen];

    let mut total = Vec::new();
    total.append(&mut vec![0, 1]);
    total.append(&mut p);
    total.push(0);
    total.append(&mut der_hash);
    total
}

pub struct DroppingProcess {
    c: std::process::Child,
}

impl Drop for DroppingProcess {
    fn drop(&mut self) {
        let _ = self.c.kill();
        let _ = self.c.wait();
    }
}

/// Runs the java smartcard simulator
pub fn run_smartcard_sim() -> Option<DroppingProcess> {
    let mut p = std::process::Command::new("java");
    let a = p.args([
        "-classpath",
        "jcardsim/target/jcardsim-3.0.5-SNAPSHOT.jar:javacard-sdk/jc305u3_kit/lib/api_classic.jar:PivApplet/bin",
        "com.licel.jcardsim.remote.VSmartCard",
        "jcardsim.cfg"]).spawn();
    if let Ok(a) = a {
        let mut b = std::process::Command::new("opensc-tool");
        let mut p = b.args([
            "--card-driver",
            "default",
            "--send-apdu",
            "80b80000120ba000000308000010000100050000020F0F7f",
        ]);
        std::thread::sleep(std::time::Duration::from_secs(5));
        let asdf = p
            .output()
            .expect("Failed to initialize smartcard simulator");
        service::log::info!(
            "Initialize output is {}",
            String::from_utf8(asdf.stdout).unwrap()
        );
        Some(DroppingProcess { c: a })
    } else {
        None
    }
}

#[cfg(target_family = "windows")]
pub struct Luid {
    luid: winapi::shared::ntdef::LUID,
}

#[cfg(target_family = "windows")]
impl Luid {
    pub fn new(
        system: Option<&str>,
        privilege: &str,
    ) -> Result<Self, winapi::shared::minwindef::DWORD> {
        let mut luid = winapi::shared::ntdef::LUID {
            LowPart: 0,
            HighPart: 0,
        };
        let arg1 = service::get_optional_utf16(system);
        let arg2 = service::get_utf16(privilege);
        let rv = unsafe {
            winapi::um::winbase::LookupPrivilegeValueW(
                arg1,
                arg2.as_ptr(),
                &mut luid as *mut winapi::shared::ntdef::LUID,
            )
        };
        if rv == 0 {
            let err = unsafe { winapi::um::errhandlingapi::GetLastError() };
            service::log::error!("Error is {} {}", rv, err);
            return Err(err);
        }
        service::log::debug!("LUID Lookup is {:?} {:?}", luid.LowPart, luid.HighPart);
        Ok(Self { luid })
    }
}

#[cfg(target_family = "windows")]
pub struct TokenPrivileges {
    tp: winapi::um::winnt::TOKEN_PRIVILEGES,
}

#[cfg(target_family = "windows")]
impl TokenPrivileges {
    pub fn enable(luid: Luid) -> Self {
        let tp = winapi::um::winnt::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [winapi::um::winnt::LUID_AND_ATTRIBUTES {
                Luid: luid.luid,
                Attributes: winapi::um::winnt::SE_PRIVILEGE_ENABLED,
            }],
        };
        Self { tp }
    }

    pub fn remove(luid: Luid) -> Self {
        let tp = winapi::um::winnt::TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [winapi::um::winnt::LUID_AND_ATTRIBUTES {
                Luid: luid.luid,
                Attributes: winapi::um::winnt::SE_PRIVILEGE_REMOVED,
            }],
        };
        Self { tp }
    }
}

#[cfg(target_family = "windows")]
pub struct TokenContainer(winapi::shared::ntdef::HANDLE);

#[cfg(target_family = "windows")]
unsafe impl Send for TokenContainer {}

#[cfg(target_family = "windows")]
pub struct Token {
    token: std::sync::Mutex<TokenContainer>,
}

#[cfg(target_family = "windows")]
impl Token {
    pub fn new_thread(
        access: winapi::shared::minwindef::DWORD,
    ) -> Result<Self, winapi::shared::minwindef::DWORD> {
        let thread_handle = unsafe { winapi::um::processthreadsapi::GetCurrentThread() };
        let mut handle = unsafe { winapi::um::processthreadsapi::GetCurrentThread() };
        let rv = unsafe {
            winapi::um::processthreadsapi::OpenThreadToken(
                thread_handle,
                access,
                0,
                &mut handle as winapi::um::winnt::PHANDLE,
            )
        };
        if rv == 0 {
            let err = unsafe { winapi::um::errhandlingapi::GetLastError() };
            service::log::warn!("Error getting thread token is {} {}", rv, err);
            return Err(err);
        }
        Ok(Self {
            token: std::sync::Mutex::new(TokenContainer(handle)),
        })
    }

    pub fn new_process(
        access: winapi::shared::minwindef::DWORD,
    ) -> Result<Self, winapi::shared::minwindef::DWORD> {
        let process_handle = unsafe { winapi::um::processthreadsapi::GetCurrentProcess() };
        let mut handle = unsafe { winapi::um::processthreadsapi::GetCurrentProcess() };
        let rv = unsafe {
            winapi::um::processthreadsapi::OpenProcessToken(
                process_handle,
                access,
                &mut handle as winapi::um::winnt::PHANDLE,
            )
        };
        if rv == 0 {
            let err = unsafe { winapi::um::errhandlingapi::GetLastError() };
            service::log::error!("Error getting process token is {} {}", rv, err);
            return Err(err);
        }
        Ok(Self {
            token: std::sync::Mutex::new(TokenContainer(handle)),
        })
    }
}

#[cfg(target_family = "windows")]
pub struct TokenPrivilegesEnabled {
    token: Token,
    prev: Vec<u8>,
}

#[cfg(target_family = "windows")]
impl TokenPrivilegesEnabled {
    pub fn new(
        token: Token,
        tp: TokenPrivileges,
    ) -> Result<Self, winapi::shared::minwindef::DWORD> {
        use std::ops::DerefMut;
        let mut len_required: winapi::shared::minwindef::DWORD = 0;
        let mut tp = tp.tp.clone();
        let mut t3 = token.token.lock().unwrap();
        let token2 = t3.deref_mut().0;
        let r = unsafe {
            winapi::um::securitybaseapi::AdjustTokenPrivileges(
                token2,
                0,
                &mut tp as *mut winapi::um::winnt::TOKEN_PRIVILEGES,
                0,
                std::ptr::null_mut(),
                &mut len_required as *mut winapi::shared::minwindef::DWORD,
            )
        };
        // `AdjustTokenPrivileges` returns nonzero on success. The test used to be inverted,
        // which reported an error every time the call worked and said nothing when it did
        // not, leaving a run that silently failed to gain the privileges it believes it
        // holds.
        if r == 0 {
            service::log::error!("Error enabling token privileges is {}", unsafe {
                winapi::um::errhandlingapi::GetLastError()
            });
        }
        let prev = vec![0; len_required as usize];
        drop(t3);
        Ok(Self { token, prev })
    }
}

/// Represents the ways user certs can make it to us
pub enum UserCert {
    /// The user certs came directly from tls, could be a user certificate or a load balancer (reverse proxy) certificate.
    HttpsCert(x509_cert::Certificate),
    /// The user certs came from http headers
    ProxyCert(x509_cert::Certificate),
}

/// A list of all the `UserCert` that the current page knows about.
pub struct UserCerts {
    pub inner: Vec<UserCert>,
}

impl UserCerts {
    /// Build a new blank list
    pub fn new() -> Self {
        Self { inner: Vec::new() }
    }

    /// Return a list of all certs, regardless of how the made it here
    pub fn all_certs(&self) -> Vec<&x509_cert::Certificate> {
        self.inner
            .iter()
            .map(|c| match c {
                UserCert::HttpsCert(a) => a,
                UserCert::ProxyCert(a) => a,
            })
            .collect()
    }
}

/// Represents the contents of a post request
#[derive(Clone)]
pub struct PostContent {
    /// The body of a request, containing some content
    body: Option<hyper::body::Bytes>,
    /// The headers, for extracting the multipart
    headers: hyper::header::HeaderMap,
}

impl PostContent {
    /// Construct a Self with the given body and headers.
    pub fn new(body: Option<hyper::body::Bytes>, headers: hyper::header::HeaderMap) -> Self {
        Self { body, headers }
    }

    /// Just get the post content
    #[allow(dead_code)]
    pub fn content(&self) -> Option<Vec<u8>> {
        self.body.as_ref().map(|d| d.to_vec())
    }

    /// Convert the post content to an ocsp request if possible.
    pub fn ocsp(&self) -> Option<ocsp::request::OcspRequest> {
        let b = self.body.as_ref()?;
        ocsp::request::OcspRequest::parse(b.as_ref()).ok()
    }

    /// Convert the post content to form data if possible
    pub fn form(&self) -> Option<url_encoded_data::UrlEncodedData<'_>> {
        if let Some(body) = self.body.as_ref() {
            let s = std::str::from_utf8(body).ok()?;
            Some(url_encoded_data::UrlEncodedData::parse_str(s))
        } else {
            None
        }
    }

    /// Convert the post content to a multipart request if possible.
    #[allow(dead_code)]
    pub fn multipart(&self) -> Option<multer::Multipart<'_>> {
        let body = self.body.as_ref()?;
        let boundary = self.headers.get("Content-Type")?;
        let b = boundary.to_str().ok()?;
        let boundary = multer::parse_boundary(b).ok()?;
        let data = futures_util::stream::once(async move {
            Result::<multer::bytes::Bytes, Infallible>::Ok(body.clone())
        });
        Some(multer::Multipart::new(data, boundary))
    }
}

impl std::io::Read for PostContent {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        let b = match self.body.as_ref() {
            None => {
                return Ok(0);
            }
            Some(a) => a,
        };
        buf.copy_from_slice(b);
        Ok(b.len())
    }
}

/// The connection type for the mysql backend, when it is compiled in
#[cfg(feature = "mysql")]
pub type MySqlConnection = mysql::PooledConn;
/// The connection type for the mysql backend, when it is not compiled in
#[cfg(not(feature = "mysql"))]
pub type MySqlConnection = ();

/// The pool type for the mysql backend, when it is compiled in
#[cfg(feature = "mysql")]
pub type MySqlPool = mysql::Pool;
/// The pool type for the mysql backend, when it is not compiled in
#[cfg(not(feature = "mysql"))]
pub type MySqlPool = ();

/// Represents the context necessary to render a webpage
pub struct WebPageContext {
    /// What kind of method was used to deliver the page?
    pub delivery: PageDelivery,
    /// Was https used to access the page?
    pub https: bool,
    /// The domain that was used to access the request
    pub domain: String,
    /// The actual page requested
    pub page: std::path::PathBuf,
    /// The proxy sub-directory
    pub proxy: String,
    /// The map of all post arguments
    pub post: PostContent,
    /// The map of all get arguments
    pub get: HashMap<String, String>,
    /// The login cookie
    pub logincookie: Option<String>,
    /// The address of the peer that made this request, when the transport has one.
    ///
    /// Recorded in every audit entry. A delivery mechanism that cannot say (a cgi
    /// front end that did not pass `REMOTE_ADDR` along) records `None` rather than
    /// guessing.
    pub peer: Option<std::net::SocketAddr>,
    /// The optional mysql server connection
    pub pool: Option<MySqlConnection>,
    /// The list of user certificates presented by the user
    pub user_certs: UserCerts,
    /// The application settings
    pub pki_type: SimplifiedPkiConfigurationEnum,
    /// The pki object
    pub pki: Arc<futures::lock::Mutex<crate::ca::PkiInstance>>,
}

#[cfg(test)]
/// Tests for the site isolation check that guards state changing endpoints.
///
/// Both directions matter here: refusing a request a browser made from another site, and
/// allowing every client that is not a browser at all.
mod site_isolation_tests {
    use super::{cross_site_state_change, is_mutating_action, is_mutating_url};

    #[test]
    fn requests_starting_at_this_site_are_allowed() {
        for site in ["same-origin", "same-site", "none"] {
            assert!(
                !cross_site_state_change(Some(site), None, Some("ca.example.com")),
                "{site} should be allowed"
            );
        }
    }

    #[test]
    fn a_foreign_page_driving_the_browser_is_refused() {
        assert!(cross_site_state_change(
            Some("cross-site"),
            Some("https://evil.example"),
            Some("ca.example.com")
        ));
    }

    #[test]
    fn an_unrecognised_site_directive_is_refused() {
        // Fail closed on anything the code does not know how to trust.
        assert!(cross_site_state_change(
            Some("something-new"),
            None,
            Some("ca.example.com")
        ));
    }

    #[test]
    fn a_non_browser_client_without_either_header_is_allowed() {
        // The android application, the card tooling and command line clients present their
        // own certificate to make their own request.
        assert!(!cross_site_state_change(None, None, Some("ca.example.com")));
    }

    #[test]
    fn an_origin_must_name_the_host_the_request_was_addressed_to() {
        assert!(!cross_site_state_change(
            None,
            Some("https://ca.example.com"),
            Some("ca.example.com")
        ));
        assert!(cross_site_state_change(
            None,
            Some("https://evil.example"),
            Some("ca.example.com")
        ));
    }

    #[test]
    fn origin_and_host_are_compared_case_insensitively() {
        assert!(!cross_site_state_change(
            None,
            Some("https://CA.Example.COM"),
            Some("ca.example.com")
        ));
    }

    #[test]
    fn an_explicit_port_may_be_added_or_dropped_by_a_proxy() {
        assert!(!cross_site_state_change(
            None,
            Some("https://ca.example.com"),
            Some("ca.example.com:8443")
        ));
        assert!(cross_site_state_change(
            None,
            Some("https://ca.example.com:8443"),
            Some("ca.example.com:9000")
        ));
    }

    #[test]
    fn a_null_origin_is_refused() {
        // Sandboxed frames and file:// pages, none of which have any business signing a
        // certificate request.
        assert!(cross_site_state_change(
            None,
            Some("null"),
            Some("ca.example.com")
        ));
        assert!(cross_site_state_change(
            None,
            Some("garbage"),
            Some("ca.example.com")
        ));
    }

    #[test]
    fn a_missing_host_cannot_be_matched() {
        assert!(cross_site_state_change(
            None,
            Some("https://ca.example.com"),
            None
        ));
    }

    #[test]
    fn mutating_endpoints_are_recognised_at_every_authority_depth() {
        assert!(is_mutating_url("/ca/request_sign.rs"));
        assert!(is_mutating_url("/pki/engineering/ca/request_sign.rs"));
        assert!(is_mutating_url("/ca/revoke_cert.rs"));
        assert!(!is_mutating_url("/ca/list.rs"));
        assert!(!is_mutating_url("/ca/get_cert.rs"));
        assert!(!is_mutating_url("/pki/privacy.rs"));
    }

    #[test]
    fn mutating_actions_are_recognised() {
        assert!(is_mutating_action("request_sign"));
        assert!(is_mutating_action("revoke_cert"));
        assert!(is_mutating_action("add_applet"));
        assert!(!is_mutating_action("view_cert"));
        assert!(!is_mutating_action("download_ca"));
    }
}
