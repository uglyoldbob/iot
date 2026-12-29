//! Everything this installation of the app was built to trust, read in at compile time.
//!
//! The authority runs a private certificate authority, which is invisible to the system
//! trust store. The client used to paper over that with
//! `danger_accept_invalid_hostnames(true)`, which switches off the one check that proves
//! the phone is talking to its own authority - and it is switched off against an endpoint
//! that signs client certificates, so anyone who can intercept the connection can complete
//! it. The replacement is to trust the issuer explicitly: the issuing CA is bundled into
//! the binary, public roots are removed, and hostname verification stays on.
//!
//! Two files make up the provisioning, both in `provisioning/` at the crate root:
//!
//! * `issuer-ca.pem` - the issuing CA certificate (a chain is accepted), PEM.
//! * `allowed_hosts.txt` - one `host[:port]` per line, `#` starts a comment.
//!
//! Both ship as placeholders, and a placeholder fails closed. An unprovisioned build makes
//! no request to any authority and shows [`Provisioning::problem`] on screen, rather than
//! falling back to a client that accepts whatever answers. Provision a device build by
//! putting the real CA in `provisioning/issuer-ca.pem`, listing its host in
//! `provisioning/allowed_hosts.txt`, and rebuilding.

use x509_cert::der::Decode;

/// The issuing CA bundled at build time.
const ISSUER_CA_PEM: &str = include_str!("../../provisioning/issuer-ca.pem");

/// The issuer hosts this build may talk to, bundled at build time.
const ALLOWED_HOSTS: &str = include_str!("../../provisioning/allowed_hosts.txt");

/// What this build was provisioned to trust.
///
/// Always constructible: an unprovisioned build is represented by [`Self::problem`] rather
/// than by a parse failure, because the registration deep link can arrive before any
/// application state exists and still has to be refused for a reason the user can read.
#[derive(Clone, Debug, Default)]
pub struct Provisioning {
    /// The issuer certificates, used as the only TLS trust anchors.
    issuer_cas: Vec<reqwest::Certificate>,
    /// Hosts that may be named as the authority, lowercased, port included if given.
    allowed_hosts: Vec<String>,
    /// Why this build cannot reach any authority, if it cannot.
    problem: Option<String>,
}

impl Provisioning {
    /// Read the bundled provisioning.
    pub fn bundled() -> Self {
        Self::from_text(ISSUER_CA_PEM, ALLOWED_HOSTS)
    }

    /// Build the provisioning from the two sources.
    ///
    /// Separate from [`Self::bundled`] so the fail-closed behaviour can be tested on inputs
    /// rather than by snapshotting whatever the checkout currently ships, which would fail
    /// for the operator who follows the instructions and provisions a real CA.
    fn from_text(ca_pem: &str, allowed_hosts: &str) -> Self {
        let mut issuer_cas = Vec::new();
        let mut problem = None;
        for block in pem_certificates(ca_pem) {
            match parse_anchor(&block) {
                Ok(cert) => issuer_cas.push(cert),
                Err(e) => {
                    problem = Some(e);
                    break;
                }
            }
        }
        if problem.is_none() && issuer_cas.is_empty() {
            problem = Some(
                "no issuing CA provisioned. Put the authority's CA certificate in \
                 provisioning/issuer-ca.pem and rebuild."
                    .to_string(),
            );
        }

        let mut hosts = Vec::new();
        for line in allowed_hosts.lines() {
            let line = line.split('#').next().unwrap_or("").trim().to_lowercase();
            if !line.is_empty() {
                hosts.push(line);
            }
        }
        if problem.is_none() && hosts.is_empty() {
            problem = Some(
                "no issuer host provisioned. List the authority in \
                 provisioning/allowed_hosts.txt and rebuild."
                    .to_string(),
            );
        }

        Provisioning {
            issuer_cas,
            allowed_hosts: hosts,
            problem,
        }
    }

    /// Whether this build can talk to an authority at all.
    pub fn is_ready(&self) -> bool {
        self.problem.is_none()
    }

    /// The reason no request may be made, for display.
    pub fn problem(&self) -> Option<&str> {
        self.problem.as_deref()
    }

    /// Whether a host may be used as the authority.
    ///
    /// Exact match only: no suffix matching, no wildcards, no subdomain inheritance. The
    /// value compared is the authority of a URL after [`issuer_host`] has taken it apart,
    /// so `pki.example.com.attacker.invalid` and `pki.example.com@attacker.invalid` are
    /// both seen for what they are and refused.
    pub fn allows(&self, host: &str) -> bool {
        !host.is_empty() && self.allowed_hosts.iter().any(|a| a == host)
    }

    /// A client that trusts the bundled issuer and nothing else.
    ///
    /// Public root certificates are removed rather than merely not relied upon, so a
    /// certificate for the authority's hostname issued by a public CA is not accepted
    /// either. Hostname verification is left on, which is the check the previous
    /// `danger_accept_invalid_hostnames(true)` threw away.
    pub fn client(
        &self,
        mut builder: reqwest::blocking::ClientBuilder,
    ) -> Result<reqwest::blocking::Client, String> {
        if let Some(problem) = &self.problem {
            return Err(problem.clone());
        }
        builder = builder.use_rustls_tls().tls_built_in_root_certs(false);
        for ca in &self.issuer_cas {
            builder = builder.add_root_certificate(ca.clone());
        }
        builder
            .build()
            .map_err(|e| format!("unable to build the pinned http client: {e}"))
    }
}

/// Turn one PEM block into a trust anchor.
///
/// `reqwest::Certificate::from_pem` does not parse anything on the rustls backend: it keeps
/// the bytes and fails only when a client is built, which would let a file full of noise
/// count as "provisioned" and then fail at the first request with a message about TLS. The
/// certificate is decoded here so an unusable provisioning is reported as what it is.
fn parse_anchor(block: &str) -> Result<reqwest::Certificate, String> {
    const CANNOT_READ: &str =
        "provisioning/issuer-ca.pem holds a certificate this build cannot read";
    let (_label, der) =
        pem_rfc7468::decode_vec(block.as_bytes()).map_err(|e| format!("{CANNOT_READ}: {e}"))?;
    let cert = x509_cert::Certificate::from_der(&der).map_err(|e| format!("{CANNOT_READ}: {e}"))?;
    // Decoded once for its own sake; handed to reqwest from the original PEM bytes.
    drop(cert);
    reqwest::Certificate::from_pem(block.as_bytes()).map_err(|e| format!("{CANNOT_READ}: {e}"))
}

/// The authority of a stored `server_url`, normalized for allow-listing.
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

/// The `BEGIN CERTIFICATE` blocks of a PEM document, each as its own string.
///
/// Certificates are handed to reqwest one at a time so a chain in `issuer-ca.pem`
/// contributes every anchor rather than only the first.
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

    /// Registration arrives over an exported deep link, so the allow list is the only
    /// thing between a QR code and handing the phone somebody else's server.
    #[test]
    fn lookalike_hosts_are_refused() {
        let mut p = Provisioning::default();
        p.allowed_hosts = vec!["pki.example.com".to_string()];
        assert!(p.allows("pki.example.com"));
        assert!(!p.allows("attacker.invalid"));
        assert!(!p.allows("pki.example.com.attacker.invalid"));
        assert!(!p.allows("sub.pki.example.com"));
        assert!(!p.allows("pki.example.com:9443"));
        assert!(!p.allows(""));
        // `https://pki.example.com@attacker.invalid/` really means attacker.invalid.
        let smuggled = issuer_host("https://pki.example.com@attacker.invalid/");
        assert_eq!(smuggled.as_deref(), Some("attacker.invalid"));
        assert!(!p.allows(smuggled.as_deref().unwrap_or("")));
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

    /// A CA to provision with, generated rather than pasted so it cannot go stale.
    fn test_ca_pem() -> String {
        let kp = rcgen::KeyPair::generate().expect("test key");
        let mut params = rcgen::CertificateParams::new(vec!["provisioning.test".to_string()])
            .expect("test params");
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test provisioning ca");
        params.self_signed(&kp).expect("self signed ca").pem()
    }

    /// A provisioning with no CA cannot be used, whatever the host list says.
    #[test]
    fn no_ca_is_not_a_provisioning() {
        let p = Provisioning::from_text("", "pki.example.com\n");
        assert!(!p.is_ready());
        let problem = p.problem().unwrap_or_default();
        // "nothing provisioned", not "the CA you gave me is broken": the placeholder has to
        // send an operator to put a certificate in, not to debug one.
        assert!(
            problem.contains("no issuing CA provisioned"),
            "unexpected problem text: {problem}"
        );
        assert!(p.client(reqwest::blocking::ClientBuilder::new()).is_err());
    }

    #[test]
    fn no_host_is_not_a_provisioning_even_with_a_ca() {
        let ca = test_ca_pem();
        assert!(!pem_certificates(&ca).is_empty());
        let p = Provisioning::from_text(&ca, "# comments only\n");
        assert!(!p.is_ready());
        assert!(
            p.problem().unwrap_or_default().contains("no issuer host"),
            "{}",
            p.problem().unwrap_or_default()
        );
    }

    /// A CA and a host is enough to be usable, and the pinned client really is built.
    #[test]
    fn a_ca_and_a_host_makes_it_ready() {
        let ca = test_ca_pem();
        let p = Provisioning::from_text(
            &ca,
            "# the production authority\n  PKI.Example.COM  \nother.example.com:8443\n",
        );
        assert!(p.is_ready(), "{}", p.problem().unwrap_or_default());
        assert_eq!(p.issuer_cas.len(), 1);
        assert!(p.allows("pki.example.com"));
        assert!(p.allows("other.example.com:8443"));
        assert!(!p.allows("attacker.example"));
        assert!(p.client(reqwest::blocking::ClientBuilder::new()).is_ok());
    }

    /// A file that claims a certificate but cannot be parsed must not become a trust anchor,
    /// and must not quietly leave an empty trust store either.
    #[test]
    fn an_unreadable_ca_is_reported_not_ignored() {
        let junk = "-----BEGIN CERTIFICATE-----\nnot base64 at all!!\n-----END CERTIFICATE-----\n";
        let p = Provisioning::from_text(junk, "pki.example.com\n");
        assert!(!p.is_ready());
        assert!(p.issuer_cas.is_empty());
        assert!(
            p.problem().unwrap_or_default().contains("cannot read"),
            "{}",
            p.problem().unwrap_or_default()
        );
    }

    /// Whatever this checkout happens to ship, "ready" and "able to make a request" have to
    /// agree, and an unprovisioned build must not be able to reach the network.
    #[test]
    fn the_bundled_provisioning_is_self_consistent() {
        let p = Provisioning::bundled();
        let client = p.client(reqwest::blocking::ClientBuilder::new());
        if p.is_ready() {
            assert!(
                !p.issuer_cas.is_empty() && !p.allowed_hosts.is_empty(),
                "a ready provisioning that trusts nothing"
            );
            assert!(client.is_ok());
        } else {
            assert!(p.problem().is_some());
            assert!(
                client.is_err(),
                "an unprovisioned build must not be able to connect"
            );
        }
    }
}
