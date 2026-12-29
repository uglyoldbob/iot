//! The authorities this device's holder has chosen to trust.
//!
//! The authority runs a private certificate authority, which is invisible to the system trust
//! store. The client used to paper over that with `danger_accept_invalid_hostnames(true)`,
//! which switches off the one check that proves the phone is talking to its own authority -
//! and it is switched off against an endpoint that signs client certificates, so anyone who
//! can intercept the connection can complete it.
//!
//! Trusting the issuer explicitly is the fix, but *who supplies the issuer* matters as much.
//! Baking one CA into the build means a separate APK per authority, which no one can ship, and
//! it leaves the holder unable to enrol with an authority nobody compiled for them. So the
//! holder decides, on the phone, once per authority:
//!
//! * A host whose certificate chains to a public root is used as any browser would use it.
//!   Nothing to install, nothing to confirm.
//! * A host running a private CA is presented to the holder - subject, issuer, validity and
//!   SHA-256 fingerprint - and is only stored after they say it matches what the operator
//!   published. Until then no request goes to it and nothing is written to the settings.
//! * A holder who would rather not go through that can add the authority's CA certificate by
//!   hand on the main screen, from the file the operator gives them.
//!
//! What is approved lives in the app's private directory ([`TRUST_FILE`]), not in the binary,
//! and is the only thing the TLS clients read: public roots stay switched off for a pinned
//! host, so a certificate for `pki.example.com` issued by some random public CA is refused
//! even after the real one was trusted. Hostname verification is never switched off anywhere,
//! which is the check the old client threw away.
//!
//! An approval made by fingerprint pins the certificate the host presented, not the CA above
//! it, because that is all a first contact can see. When the authority replaces that
//! certificate the app stops and the holder approves the new one; adding the authority's CA
//! certificate by hand instead survives rotations until the CA itself changes.
//!
//! ## The one place an unverified connection exists
//!
//! Learning a private CA's certificate requires contacting the authority before trusting it.
//! [`discover`] does that in two steps, and only step two is uncertified: it tries an ordinary
//! verified connection first, and falls back to a handshake that ignores the certificate *sole
//! to read the peer certificate off it*, which is then shown to the holder for confirmation and
//! used for nothing else. That is trust on first use, and like SSH it is only as good as the
//! fingerprint comparison the holder performs against a channel the attacker does not control.
//! The app makes that the only way in, so an attacker who cannot make the user tap "Trust"
//! cannot register a device, and a build that has never been approved by its holder cannot
//! reach any authority at all.
//!
//! The trade-off against a compile time pin is honest: a compile time pin cannot be edited
//! without rebuilding the app, this can be edited by whoever can write to the app's private
//! directory. On Android that is the app's own UID, so it costs nothing against the attacks
//! that matter here, and it is what makes one APK serve every authority.

use serde::{Deserialize, Serialize};
use std::path::PathBuf;
use std::time::Duration;
use x509_cert::der::Decode;

use super::certificate;

/// The file the approved authorities live in, inside the app's private directory.
const TRUST_FILE: &str = "authorities.toml";

/// The format version this build writes.
const CURRENT_VERSION: u32 = 1;

/// How long a discovery attempt waits for an authority that is not answering.
///
/// Registration is interactive, so an unreachable host has to produce a message on screen
/// rather than a spinner until the operating system gives up on the socket.
const DISCOVERY_TIMEOUT: Duration = Duration::from_secs(15);

/// The shape of the trust file, so a future format change can be recognised rather than
/// silently read as an empty list.
#[derive(Debug, Default, Deserialize, Serialize)]
struct Store {
    #[serde(default)]
    version: u32,
    #[serde(default)]
    authorities: Vec<Authority>,
}

/// One authority the holder agreed to trust, and how its certificate is checked.
///
/// The fields are flat because TOML cannot write a tag before the values that follow it;
/// [`Authority::anchor`] is the shape the rest of the code matches on.
#[derive(Clone, Debug, PartialEq, Eq, Default, Deserialize, Serialize)]
pub struct Authority {
    /// The authority of a URL, lowercased, port included if given. Matching is exact: no
    /// suffix matching, no wildcards, no subdomain inheritance.
    #[serde(default)]
    pub host: String,
    /// The certificates used as the only trust anchors for `host`, PEM.
    ///
    /// Empty means the holder is trusting the ordinary web anchors instead, because the
    /// certificate presented at enrolment time chained to a public root.
    #[serde(default)]
    pub pinned_pem: String,
    /// The subject of the certificate that was approved, for display.
    #[serde(default)]
    pub label: String,
    /// SHA-256 of that certificate, colon separated, for display and for explaining a
    /// refusal after the authority replaced it. Empty for [`Anchor::Public`], whose
    /// certificate changes on a schedule nobody controls.
    #[serde(default)]
    pub fingerprint: String,
}

/// How a host's certificate is checked.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Anchor<'a> {
    /// The system's public roots, and the hostname check.
    Public,
    /// These certificates and nothing else.
    Pinned(&'a str),
}

impl Authority {
    /// An authority whose certificate chained to a public root.
    pub fn public(host: impl Into<String>) -> Self {
        Authority {
            host: host.into(),
            pinned_pem: String::new(),
            label: "a certificate from a public authority".to_string(),
            fingerprint: String::new(),
        }
    }

    /// An authority the holder approved by fingerprint.
    pub fn pinned(host: impl Into<String>, presented: &certificate::CertSummary) -> Self {
        Authority {
            host: host.into(),
            pinned_pem: presented.pem.clone(),
            label: presented.subject.clone(),
            fingerprint: presented.fingerprint.clone(),
        }
    }

    /// The anchors this host's traffic has to satisfy.
    pub fn anchor(&self) -> Anchor<'_> {
        if self.pinned_pem.is_empty() {
            Anchor::Public
        } else {
            Anchor::Pinned(&self.pinned_pem)
        }
    }

    /// Whether this is the record for `host`.
    pub fn serves(&self, host: &str) -> bool {
        !host.is_empty() && self.host == host
    }
}

/// What an approach to an authority turned up.
#[derive(Clone, Debug)]
pub enum Discovery {
    /// The certificate chained to a public root and named the host, so web trust applies and
    /// there is no fingerprint for the holder to compare.
    Public,
    /// The certificate the host presented, for the holder to confirm before it is trusted.
    Presented(certificate::CertSummary),
}

/// An authority the holder is typing in, before it has been checked.
///
/// The alternative to accepting whatever a first contact happens to present: an operator can
/// hand over their CA certificate on a web page, on paper, or by mail, and the holder enters
/// it here. Nothing on the network can then take part in the decision, and the approval
/// survives every rotation of the server certificate below that CA.
#[derive(Clone, Debug, Default)]
pub struct Draft {
    /// The host, as typed: a bare `host[:port]` or a full URL both work.
    pub host: String,
    /// The PEM certificate, or a chain of them.
    pub pem: String,
}

impl Draft {
    /// The authority this draft describes, once the host and the certificate both hold up.
    ///
    /// The label and fingerprint shown to the holder are taken from the first certificate in
    /// the document, which is what an operator quotes when they publish one.
    pub fn build(&self) -> Result<Authority, String> {
        let host = issuer_host(&self.host).ok_or_else(|| {
            "that is not a host an authority can be reached at, like pki.example.com".to_string()
        })?;
        let pem = self.pem.trim().to_string();
        let first = pem_certificates(&pem)
            .into_iter()
            .next()
            .ok_or_else(|| "no certificate found in what was entered".to_string())?;
        let summary = certificate::summarize(&first)?;
        Ok(Authority {
            host,
            pinned_pem: pem,
            label: summary.subject,
            fingerprint: summary.fingerprint,
        })
    }
}

/// What this device has been told to trust.
///
/// Always constructible: a device with no approved authority is represented by an empty list,
/// and a device that cannot read its own trust file by [`Self::problem`], because the
/// registration deep link can arrive before any application state exists and still has to be
/// answered for a reason the holder can read.
#[derive(Clone, Debug, Default)]
pub struct Provisioning {
    /// Where the trust file is kept, `None` on a device with no private storage directory.
    path: Option<PathBuf>,
    authorities: Vec<Authority>,
    /// Why trust cannot be read or saved here, as opposed to simply not having been given yet.
    problem: Option<String>,
}

impl Provisioning {
    /// Read the holder's approvals from the app's private directory.
    ///
    /// No file is the normal state of a freshly installed app and is not a problem; an
    /// unreadable or unparseable file is, because the app would otherwise be trusting nothing
    /// while looking like a device that has simply not enrolled yet.
    pub fn load(dir: Option<PathBuf>) -> Self {
        let Some(dir) = dir else {
            return Provisioning {
                path: None,
                authorities: Vec::new(),
                problem: Some(
                    "this installation has no private storage, so it cannot remember an \
                     authority it was told to trust"
                        .to_string(),
                ),
            };
        };
        let path = dir.join(TRUST_FILE);
        match std::fs::read(&path) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Provisioning {
                path: Some(path),
                authorities: Vec::new(),
                problem: None,
            },
            Err(e) => Provisioning {
                path: Some(path.clone()),
                authorities: Vec::new(),
                problem: Some(format!(
                    "the list of trusted authorities could not be read from {}: {e}",
                    path.display()
                )),
            },
            Ok(bytes) => match toml::from_str::<Store>(&String::from_utf8_lossy(&bytes)) {
                Err(e) => Provisioning {
                    path: Some(path.clone()),
                    authorities: Vec::new(),
                    problem: Some(format!(
                        "the list of trusted authorities in {} could not be understood ({e}); \
                         nothing is trusted until it is replaced",
                        path.display()
                    )),
                },
                Ok(store) => {
                    let mut p = Provisioning {
                        path: Some(path),
                        authorities: store.authorities,
                        problem: None,
                    };
                    if p.problem.is_none() && store.version > CURRENT_VERSION {
                        p.problem = Some(format!(
                            "the trusted authorities were written by a newer version of this \
                             app (format {}), which this build cannot interpret",
                            store.version
                        ));
                        p.authorities.clear();
                    }
                    p
                }
            },
        }
    }

    /// The authorities the holder has approved.
    pub fn authorities(&self) -> &[Authority] {
        &self.authorities
    }

    /// Whether any authority has been approved yet.
    pub fn is_empty(&self) -> bool {
        self.authorities.is_empty()
    }

    /// Record an approved authority and persist it.
    ///
    /// Re-approving a host replaces its record, which is how a replaced certificate is
    /// accepted: there is no second trust record to conflict with the first.
    pub fn grant(&mut self, authority: Authority) -> Result<(), String> {
        if authority.host.is_empty() {
            return Err("an authority has to name a host".to_string());
        }
        if let Anchor::Pinned(pem) = authority.anchor() {
            // Validate before saving. A trust record that cannot be turned into anchors would
            // otherwise sit in the file and fail every request with a TLS error.
            anchors_from_pem(pem)?;
        }
        let before = self.authorities.clone();
        match self.position(&authority.host) {
            Some(i) => self.authorities[i] = authority,
            None => self.authorities.push(authority),
        }
        self.save_or_undo(before)
    }

    /// Withdraw trust from a host, on purpose, by the holder.
    pub fn revoke(&mut self, host: &str) -> Result<(), String> {
        let before = self.authorities.clone();
        self.authorities.retain(|a| !a.serves(host));
        self.save_or_undo(before)
    }

    /// Persist the list, putting it back the way it was if that fails.
    ///
    /// Without the rollback the screen would report a decision the next start does not agree
    /// with - which for "Remove" is the wrong way to disagree: the holder would believe a
    /// withdrawn authority was gone while the file still handed it back.
    fn save_or_undo(&mut self, before: Vec<Authority>) -> Result<(), String> {
        match self.save() {
            Ok(()) => Ok(()),
            Err(e) => {
                self.authorities = before;
                Err(e)
            }
        }
    }

    /// Write the approvals back to the private directory.
    fn save(&self) -> Result<(), String> {
        let Some(path) = &self.path else {
            return Err(
                "this installation has no private storage, so the approval cannot be kept"
                    .to_string(),
            );
        };
        let encoded = toml::to_string_pretty(&Store {
            version: CURRENT_VERSION,
            authorities: self.authorities.clone(),
        })
        .map_err(|e| format!("the approvals could not be encoded: {e}"))?;
        std::fs::write(path, encoded.as_bytes()).map_err(|e| {
            format!(
                "the approvals could not be saved to {}: {e}",
                path.display()
            )
        })
    }

    fn position(&self, host: &str) -> Option<usize> {
        self.authorities.iter().position(|a| a.serves(host))
    }

    /// The record for a host, if the holder approved one.
    pub fn authority_for(&self, host: &str) -> Option<&Authority> {
        self.position(host).map(|i| &self.authorities[i])
    }

    /// Whether this host may be used as an authority at all.
    ///
    /// Exact match on the authority of a URL after [`issuer_host`] has taken it apart, so
    /// `pki.example.com.attacker.invalid` and `pki.example.com@attacker.invalid` are both seen
    /// for what they are and refused.
    pub fn allows(&self, host: &str) -> bool {
        self.problem.is_none() && self.authority_for(host).is_some()
    }

    /// Why nothing can be trusted here, as opposed to nothing having been approved yet.
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    /// A client for one host, that trusts only what the holder approved for that host.
    ///
    /// Anchors are per host on purpose: a device that trusts its authority's public-CA
    /// certificate must not therefore accept a certificate from any public CA for the private
    /// authority it also uses, and vice versa.
    pub fn client(
        &self,
        mut builder: reqwest::blocking::ClientBuilder,
        host: &str,
    ) -> Result<reqwest::blocking::Client, String> {
        if let Some(problem) = &self.problem {
            return Err(problem.clone());
        }
        let Some(authority) = self.authority_for(host) else {
            return Err(format!(
                "{host} is not a certificate authority this device has been told to trust"
            ));
        };
        builder = builder.use_rustls_tls();
        builder = match authority.anchor() {
            Anchor::Public => builder.tls_built_in_root_certs(true),
            Anchor::Pinned(pem) => {
                builder = builder.tls_built_in_root_certs(false);
                for anchor in anchors_from_pem(pem)? {
                    builder = builder.add_root_certificate(anchor);
                }
                builder
            }
        };
        builder
            .build()
            .map_err(|e| format!("unable to build the pinned http client: {e}"))
    }
}

/// Turn every PEM block of an anchor document into a trust anchor.
///
/// `reqwest::Certificate::from_pem` does not parse anything on the rustls backend: it keeps the
/// bytes and fails only when a client is built, which would let a file full of noise count as
/// an approval and then fail at the first request with a message about TLS. Each block is
/// decoded here so an unusable approval is reported as what it is.
fn anchors_from_pem(pem: &str) -> Result<Vec<reqwest::Certificate>, String> {
    const CANNOT_READ: &str = "the trusted certificate is one this app cannot read";
    let mut anchors = Vec::new();
    for block in pem_certificates(pem) {
        let (_label, der) =
            pem_rfc7468::decode_vec(block.as_bytes()).map_err(|e| format!("{CANNOT_READ}: {e}"))?;
        let cert =
            x509_cert::Certificate::from_der(&der).map_err(|e| format!("{CANNOT_READ}: {e}"))?;
        // Decoded once for its own sake; handed to reqwest from the original PEM bytes.
        drop(cert);
        anchors.push(
            reqwest::Certificate::from_pem(block.as_bytes())
                .map_err(|e| format!("{CANNOT_READ}: {e}"))?,
        );
    }
    if anchors.is_empty() {
        return Err(CANNOT_READ.to_string());
    }
    Ok(anchors)
}

/// The `BEGIN CERTIFICATE` blocks of a PEM document, each as its own string.
///
/// Certificates are handed to reqwest one at a time so a chain contributes every anchor rather
/// than only the first.
fn pem_certificates(pem: &str) -> Vec<String> {
    const BEGIN: &str = "-----BEGIN CERTIFICATE-----";
    const END: &str = "-----END CERTIFICATE-----";
    let mut blocks = Vec::new();
    let mut rest = pem;
    while let Some(start) = rest.find(BEGIN) {
        let after_begin = &rest[start..];
        let Some(end_rel) = after_begin.find(END) else {
            break;
        };
        blocks.push(after_begin[..end_rel + END.len()].to_string());
        rest = &after_begin[end_rel + END.len()..];
    }
    blocks
}

/// Find out how an authority's certificate should be checked, without trusting anything.
///
/// Returns [`Discovery::Public`] when an ordinary verified connection to `host` succeeds, and
/// [`Discovery::Presented`] with whatever the host presented when it does not because of the
/// certificate. A host that is simply down stays an error: falling back to the uncertified
/// handshake for a network failure would tell the holder to compare fingerprints for an
/// authority that never answered.
pub fn discover(host: &str) -> Result<Discovery, String> {
    let url = format!("https://{host}/");
    let verified = reqwest::blocking::ClientBuilder::new()
        .use_rustls_tls()
        // Only the host the holder named can be trusted, so a hop somewhere else earns
        // nothing. Any response, even a redirect, means the handshake and the name check
        // succeeded, which is all this function is asking.
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DISCOVERY_TIMEOUT)
        .timeout(DISCOVERY_TIMEOUT);
    match verified
        .build()
        .map_err(|e| e.to_string())?
        .get(&url)
        .send()
    {
        Ok(_) => return Ok(Discovery::Public),
        Err(e) if !is_certificate_problem(&e) => {
            return Err(format!(
                "this device could not reach {host}: {e}. Nothing was trusted or stored."
            ))
        }
        Err(e) => log::debug!("verified connection to {host} failed on its certificate: {e}"),
    }

    // Step two. This is the only client in the app that does not check the server's
    // certificate, and the only thing taken from it is the DER of the certificate it
    // presented, which becomes the text of a confirmation screen. No path through here
    // returns a client, a body, or a trust decision.
    let capturing = reqwest::blocking::ClientBuilder::new()
        .use_rustls_tls()
        .danger_accept_invalid_certs(true)
        .tls_info(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(DISCOVERY_TIMEOUT)
        .timeout(DISCOVERY_TIMEOUT);
    let response = capturing
        .build()
        .map_err(|e| e.to_string())?
        .get(&url)
        .send()
        .map_err(|e| format!("this device could not reach {host} to read its certificate: {e}"))?;
    let der = response
        .extensions()
        .get::<reqwest::tls::TlsInfo>()
        .and_then(reqwest::tls::TlsInfo::peer_certificate)
        .ok_or_else(|| format!("{host} did not present a certificate to confirm"))?;
    let pem = pem_rfc7468::encode_string("CERTIFICATE", pem_rfc7468::LineEnding::LF, der)
        .map_err(|e| format!("the certificate from {host} could not be written out: {e}"))?;
    Ok(Discovery::Presented(certificate::summarize(&pem)?))
}

/// Whether a failed connection failed because of the certificate, rather than because the
/// authority is not there.
fn is_certificate_problem(e: &reqwest::Error) -> bool {
    if !e.is_connect() {
        return false;
    }
    // reqwest's own message is about the request; what the TLS layer rejected only appears
    // further down the chain it hands back, so the whole chain has to be read.
    let mut text = e.to_string().to_lowercase();
    let mut cause = std::error::Error::source(e);
    while let Some(next) = cause {
        text.push(' ');
        text.push_str(&next.to_string().to_lowercase());
        cause = next.source();
    }
    // rustls names what it rejected in the message it puts on that chain, which is all there
    // is: `reqwest::Error` carries no kind for a certificate failure.
    [
        "certificate",
        "issuer",
        "hostname",
        "not valid for",
        "expired",
        "revoked",
        "bad certificate",
        "handshake",
        "alert",
    ]
    .iter()
    .any(|marker| text.contains(marker))
}

/// The authority of a stored `server_url`, normalized for the trust list.
///
/// Accepts either a bare `host[:port][/path]` (what registration stores) or a full URL, and
/// returns `None` for anything without a usable host.
pub fn issuer_host(url: &str) -> Option<String> {
    let mut rest = url.trim();
    for scheme in ["https://", "http://"] {
        if let Some(r) = rest.strip_prefix(scheme) {
            rest = r;
            break;
        }
    }
    // Drop path, query and fragment.
    for sep in ['/', '?', '#'] {
        rest = rest.split(sep).next().unwrap_or("");
    }
    // Anything before the last `@` is userinfo, not host.
    if rest.contains('@') {
        rest = rest.rsplit_once('@').map(|(_, h)| h).unwrap_or("");
    }
    let host = rest.trim().to_lowercase();
    if host.is_empty() || host.contains(char::is_whitespace) {
        return None;
    }
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_bare_authority_is_a_host() {
        assert_eq!(
            issuer_host("pki.example.com").as_deref(),
            Some("pki.example.com")
        );
    }

    #[test]
    fn schemes_paths_and_queries_are_stripped() {
        assert_eq!(
            issuer_host("https://pki.example.com/ca/register_android.rs?action=x").as_deref(),
            Some("pki.example.com")
        );
        assert_eq!(
            issuer_host("pki.example.com:8443/path#frag").as_deref(),
            Some("pki.example.com:8443")
        );
    }

    #[test]
    fn hosts_are_lowercased() {
        assert_eq!(
            issuer_host("PKI.Example.COM").as_deref(),
            Some("pki.example.com")
        );
    }

    #[test]
    fn a_missing_host_is_not_a_host() {
        assert_eq!(issuer_host("https://"), None);
        assert_eq!(issuer_host(""), None);
        assert_eq!(issuer_host("not a host"), None);
    }

    #[test]
    fn pem_blocks_are_split_out_of_a_larger_file() {
        let pem = "subject: nothing\n-----BEGIN CERTIFICATE-----\nQUJD\n-----END CERTIFICATE-----\nprose\n-----BEGIN CERTIFICATE-----\nREVm\n-----END CERTIFICATE-----\n";
        let blocks = pem_certificates(pem);
        assert_eq!(blocks.len(), 2);
        assert!(blocks[0].starts_with("-----BEGIN CERTIFICATE-----"));
        assert!(blocks[0].ends_with("-----END CERTIFICATE-----"));
        assert!(blocks[1].contains("REVm"));
    }

    /// A host typed as a URL is still the same authority, and the certificate is the one
    /// whose fingerprint the operator quotes.
    #[test]
    fn a_hand_written_authority_is_read_out_of_what_was_typed() {
        let pem = test_ca_pem();
        let draft = Draft {
            host: "https://PKI.Example.COM/ca/".to_string(),
            pem: format!("here is the certificate:\n{pem}"),
        };
        let authority = draft.build().expect("a host and a certificate");
        assert_eq!(authority.host, "pki.example.com");
        assert_eq!(authority.label, "test issuing ca");
        assert_eq!(authority.fingerprint.matches(':').count(), 31);
        assert!(matches!(authority.anchor(), Anchor::Pinned(_)));
    }

    /// Half an authority must not become a trust record.
    #[test]
    fn a_draft_needs_both_a_host_and_a_certificate() {
        assert!(Draft::default().build().is_err());
        assert!(Draft {
            host: "pki.example.com".to_string(),
            pem: "prose, not a certificate".to_string(),
        }
        .build()
        .is_err());
        assert!(Draft {
            host: "not a host at all".to_string(),
            pem: test_ca_pem(),
        }
        .build()
        .is_err());
    }

    /// What was entered is what gets saved, so a chain stays a chain.
    #[test]
    fn a_hand_written_chain_is_kept_whole() {
        let mut p = Provisioning::load(Some(scratch_dir("handwritten")));
        let pem = format!("{}{}", test_ca_pem(), test_ca_pem());
        let authority = Draft {
            host: "pki.example.com".to_string(),
            pem: pem.clone(),
        }
        .build()
        .expect("two certificates");
        p.grant(authority).expect("grant");
        let got = p.authority_for("pki.example.com").expect("record");
        assert_eq!(got.pinned_pem.trim(), pem.trim());
        assert_eq!(pem_certificates(&got.pinned_pem).len(), 2);
    }

    /// A CA to trust with, generated rather than pasted so it cannot go stale.
    fn test_ca_pem() -> String {
        let kp = rcgen::KeyPair::generate().expect("test key");
        let mut params =
            rcgen::CertificateParams::new(vec!["pki.test".to_string()]).expect("test params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test issuing ca");
        params.self_signed(&kp).expect("self signed ca").pem()
    }

    /// A directory that belongs to one test and is cleaned up behind it.
    fn scratch_dir(name: &str) -> PathBuf {
        let unique = format!("nfc-desfire-trust-{}-{}", name, std::process::id());
        let dir = std::env::temp_dir().join(unique);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir
    }

    /// A freshly installed device trusts nothing, so it cannot reach anything - and says so
    /// without pretending something is broken.
    #[test]
    fn a_new_device_trusts_nothing_and_reaches_nothing() {
        let dir = scratch_dir("empty");
        let p = Provisioning::load(Some(dir.clone()));
        assert!(p.problem().is_none(), "{}", p.problem().unwrap_or_default());
        assert!(p.is_empty());
        assert!(!p.allows("pki.example.com"));
        assert!(p
            .client(reqwest::blocking::ClientBuilder::new(), "pki.example.com")
            .is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    /// Nothing to write to is a reason to refuse an approval out loud, not to accept it and
    /// lose it at the next start.
    #[test]
    fn an_approval_that_cannot_be_kept_is_refused() {
        let p = Provisioning::load(None);
        assert!(p.problem().is_some());
        let err = p
            .clone()
            .grant(Authority::public("pki.example.com"))
            .expect_err("no storage, no approval");
        assert!(err.contains("private storage"), "{err}");
    }

    /// The whole point of the change: what one holder approves does not affect another
    /// install, and it survives a restart.
    #[test]
    fn an_approval_is_stored_and_read_back() {
        let dir = scratch_dir("roundtrip");
        let mut p = Provisioning::load(Some(dir.clone()));
        p.grant(Authority::public("pki.example.com"))
            .expect("grant");
        assert!(p.allows("pki.example.com"));

        let again = Provisioning::load(Some(dir.clone()));
        assert_eq!(again.authorities(), p.authorities());
        assert!(again
            .client(reqwest::blocking::ClientBuilder::new(), "pki.example.com")
            .is_ok());
        std::fs::remove_dir_all(dir).ok();
    }

    /// Trust is per host. Approving one authority must not open the others to it.
    #[test]
    fn an_authority_is_only_the_authority_it_was_approved_for() {
        let dir = scratch_dir("per-host");
        let mut p = Provisioning::load(Some(dir.clone()));
        p.grant(Authority::public("pki.example.com"))
            .expect("grant");
        assert!(p.allows("pki.example.com"));
        assert!(!p.allows("attacker.invalid"));
        assert!(!p.allows("pki.example.com.attacker.invalid"));
        assert!(!p.allows("sub.pki.example.com"));
        assert!(!p.allows("pki.example.com:9443"));
        assert!(p
            .client(reqwest::blocking::ClientBuilder::new(), "attacker.invalid")
            .is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    /// `https://pki.example.com@attacker.invalid/` really means attacker.invalid.
    #[test]
    fn a_smuggled_authority_in_the_link_is_the_attacker() {
        let mut p = Provisioning::load(Some(scratch_dir("smuggle")));
        p.grant(Authority::public("pki.example.com"))
            .expect("grant");
        let smuggled = issuer_host("https://pki.example.com@attacker.invalid/");
        assert_eq!(smuggled.as_deref(), Some("attacker.invalid"));
        assert!(!p.allows(smuggled.as_deref().unwrap_or("")));
    }

    /// A pinned authority has to be a certificate, not prose; the check happens when the
    /// approval is made rather than at the first request.
    #[test]
    fn junk_is_not_an_anchor() {
        let mut p = Provisioning::load(Some(scratch_dir("junk")));
        let junk = Authority {
            host: "pki.example.com".to_string(),
            pinned_pem:
                "-----BEGIN CERTIFICATE-----\nnot base64 at all!!\n-----END CERTIFICATE-----"
                    .to_string(),
            label: "junk".to_string(),
            fingerprint: String::new(),
        };
        let err = p.grant(junk).expect_err("junk must not be stored");
        assert!(err.contains("cannot read"), "{err}");
        assert!(
            !p.allows("pki.example.com"),
            "a refused grant still applied"
        );
    }

    /// A real CA is a real anchor, and the pinned client really is built.
    #[test]
    fn a_pinned_certificate_becomes_a_client() {
        let mut p = Provisioning::load(Some(scratch_dir("pinned")));
        let summary = certificate::summarize(&test_ca_pem()).expect("a real ca");
        p.grant(Authority::pinned("pki.example.com", &summary))
            .expect("grant");
        assert!(p.allows("pki.example.com"));
        let got = p.authority_for("pki.example.com").expect("record");
        assert_eq!(got.fingerprint, summary.fingerprint);
        assert_eq!(got.label, summary.subject);
        assert!(matches!(got.anchor(), Anchor::Pinned(_)));
        assert!(p
            .client(reqwest::blocking::ClientBuilder::new(), "pki.example.com")
            .is_ok());
    }

    /// Approving the same host again replaces it, which is how a rotated certificate gets in
    /// without the device ending up with two authorities for one host.
    #[test]
    fn re_approving_a_host_replaces_it() {
        let dir = scratch_dir("replace");
        let mut p = Provisioning::load(Some(dir.clone()));
        let first = certificate::summarize(&test_ca_pem()).expect("first ca");
        let second = certificate::summarize(&test_ca_pem()).expect("second ca");
        assert_ne!(first.fingerprint, second.fingerprint);
        p.grant(Authority::pinned("pki.example.com", &first))
            .expect("first grant");
        p.grant(Authority::pinned("pki.example.com", &second))
            .expect("second grant");
        assert_eq!(p.authorities().len(), 1);
        let again = Provisioning::load(Some(dir.clone()));
        assert_eq!(again.authorities()[0].fingerprint, second.fingerprint);
        std::fs::remove_dir_all(dir).ok();
    }

    /// Withdrawing trust has to survive the restart, or "remove" would be decorative.
    #[test]
    fn trust_can_be_withdrawn() {
        let dir = scratch_dir("revoke");
        let mut p = Provisioning::load(Some(dir.clone()));
        p.grant(Authority::public("pki.example.com"))
            .expect("grant");
        p.grant(Authority::public("other.example.com"))
            .expect("grant");
        p.revoke("pki.example.com").expect("revoke");
        assert!(!p.allows("pki.example.com"));
        assert!(p.allows("other.example.com"));
        let again = Provisioning::load(Some(dir.clone()));
        assert!(!again.allows("pki.example.com"));
        assert!(again.allows("other.example.com"));
        std::fs::remove_dir_all(dir).ok();
    }

    /// A failed write has to leave the screen saying what the disk does.
    ///
    /// "Remove" that only removed it until the next start would be the worst possible failure
    /// for a holder trying to take trust back.
    #[test]
    fn an_unsavable_change_is_taken_back_again() {
        // A directory that does not exist: every write to it fails.
        let missing = std::env::temp_dir().join("nfc-desfire-trust-no-such-dir");
        let _ = std::fs::remove_dir_all(&missing);
        let mut p = Provisioning::load(Some(missing.join("private")));
        let err = p
            .grant(Authority::public("pki.example.com"))
            .expect_err("nowhere to save");
        assert!(err.contains("could not be saved"), "{err}");
        assert!(!p.allows("pki.example.com"), "refused but applied anyway");

        // And the same for a removal: the list has to stay as it was on the disk.
        let dir = scratch_dir("revoke-undo");
        let mut p = Provisioning::load(Some(dir.clone()));
        p.grant(Authority::public("pki.example.com"))
            .expect("grant");
        // Make the file unwritable by replacing the directory with a file.
        std::fs::remove_dir(dir.join(TRUST_FILE)).ok();
        std::fs::remove_dir_all(&dir).expect("clear scratch");
        std::fs::write(&dir, b"not a directory").expect("block the path");
        let err = p.revoke("pki.example.com").expect_err("nowhere to save");
        assert!(err.contains("could not be saved"), "{err}");
        assert!(
            p.allows("pki.example.com"),
            "the screen withdrew trust the file still grants"
        );
    }

    /// A trust file that cannot be understood must not read as "nobody has enrolled yet".
    #[test]
    fn a_corrupt_trust_file_is_reported_and_shares_nothing() {
        let dir = scratch_dir("corrupt");
        std::fs::write(dir.join(TRUST_FILE), b"authorities = [ this is not toml").expect("write");
        let p = Provisioning::load(Some(dir.clone()));
        assert!(p
            .problem()
            .unwrap_or_default()
            .contains("could not be understood"));
        assert!(!p.allows("pki.example.com"));
        assert!(p
            .client(reqwest::blocking::ClientBuilder::new(), "pki.example.com")
            .is_err());
        std::fs::remove_dir_all(dir).ok();
    }

    /// A file from a format this build does not know is not a licence to ignore what is in it.
    #[test]
    fn a_future_format_is_not_guessed_at() {
        let dir = scratch_dir("future");
        std::fs::write(
            dir.join(TRUST_FILE),
            format!(
                "version = {}\n[[authorities]]\nhost = \"pki.example.com\"\n",
                CURRENT_VERSION + 1
            )
            .as_bytes(),
        )
        .expect("write");
        let p = Provisioning::load(Some(dir.clone()));
        assert!(p.problem().unwrap_or_default().contains("newer version"));
        assert!(p.authorities().is_empty());
        std::fs::remove_dir_all(dir).ok();
    }

    /// Whatever a device happens to have approved, "able to build a client" and "trusted this
    /// host" have to agree, and an unapproved host must never get one.
    #[test]
    fn trust_and_the_clients_it_builds_agree() {
        let dir = scratch_dir("consistent");
        let mut p = Provisioning::load(Some(dir.clone()));
        assert!(p
            .client(reqwest::blocking::ClientBuilder::new(), "pki.example.com")
            .is_err());
        p.grant(Authority::public("pki.example.com"))
            .expect("grant");
        assert!(p
            .client(reqwest::blocking::ClientBuilder::new(), "pki.example.com")
            .is_ok());
        assert!(p
            .client(reqwest::blocking::ClientBuilder::new(), "other.example.com")
            .is_err());
        std::fs::remove_dir_all(dir).ok();
    }
}
