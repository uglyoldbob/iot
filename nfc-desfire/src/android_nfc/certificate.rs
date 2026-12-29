//! Checking the certificate the authority hands back before the app agrees to be it.
//!
//! Registration ends with the client asking `register_android.rs?check=1&type=pem&serial=…`
//! and storing whatever came back. That response is server controlled text, and it used to
//! be written straight into `settings.certificate` with no parsing, no comparison against
//! the serial the client asked for, and no chance for the holder to look at what was being
//! installed. A response that was an error page, a different certificate, or a certificate
//! for somebody else's key would all have been stored the same way.
//!
//! [`validate`] parses the response, requires the serial to be the one issued for this
//! device's request, and requires the certificate to belong to the device private key. What
//! comes back is a [`CertSummary`] built to be shown: the caller must get an explicit yes
//! from the user before storing anything.
//!
//! The certificate is not path-verified here. The channel it arrived on is already pinned
//! to the issuing CA by [`super::provisioning`], and the serial plus key-ownership checks
//! are what establish that this response is the certificate for this device.

use sha2::{Digest, Sha256};
use x509_cert::der::{Decode, Encode};
use x509_cert::Certificate;

/// What the holder is being asked to accept.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CertSummary {
    /// The certificate exactly as it will be stored.
    pub pem: String,
    /// The serial number, as colon separated hex.
    pub serial: String,
    /// The subject, most specific name first.
    pub subject: String,
    /// The issuer.
    pub issuer: String,
    /// Start of validity.
    pub not_before: String,
    /// End of validity.
    pub not_after: String,
    /// SHA-256 of the DER, colon separated, for comparing against what the operator
    /// approved out of band.
    pub fingerprint: String,
}

/// Render an X.501 name for a confirmation screen.
///
/// Attribute values are decoded lossily rather than parsed per type: this is a display
/// string a human reads, and the values are bounded by the certificate that the serial and
/// key checks have already tied to this device.
fn name_to_string(name: &x509_cert::name::Name) -> String {
    let mut parts = Vec::new();
    // Most specific relative name first, as certificate viewers do.
    for rdn in name.0.iter().rev() {
        for atv in rdn.0.iter() {
            let value = String::from_utf8_lossy(atv.value.value()).into_owned();
            parts.push(value);
        }
    }
    if parts.is_empty() {
        "(no subject)".to_string()
    } else {
        parts.join(", ")
    }
}

/// Colon separated hex, the form fingerprints and serials are read aloud in.
pub fn colon_hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .map(|b| format!("{b:02X}"))
        .collect::<Vec<_>>()
        .join(":")
}

/// Compare two serial numbers ignoring the leading zero DER adds to keep them positive.
fn serials_match(cert_serial: &[u8], expected: &[u8]) -> bool {
    fn trim(s: &[u8]) -> &[u8] {
        let mut i = 0;
        while i + 1 < s.len() && s[i] == 0 {
            i += 1;
        }
        &s[i..]
    }
    !expected.is_empty() && trim(cert_serial) == trim(expected)
}

/// A certificate summary for display, with no checks beyond "this parses".
pub fn summarize(pem: &str) -> Result<CertSummary, String> {
    let (_label, der) = pem_rfc7468::decode_vec(pem.as_bytes())
        .map_err(|e| format!("the authority did not return a PEM certificate: {e}"))?;
    let cert = Certificate::from_der(&der)
        .map_err(|e| format!("the certificate returned by the authority did not parse: {e}"))?;
    let tbs = &cert.tbs_certificate;
    let mut hasher = Sha256::new();
    hasher.update(&der);
    Ok(CertSummary {
        pem: pem.to_string(),
        serial: colon_hex(tbs.serial_number.as_bytes()),
        subject: name_to_string(&tbs.subject),
        issuer: name_to_string(&tbs.issuer),
        not_before: tbs.validity.not_before.to_string(),
        not_after: tbs.validity.not_after.to_string(),
        fingerprint: colon_hex(&hasher.finalize()),
    })
}

/// Check that `key_der` is the private half of the certificate's public key.
///
/// This cannot be delegated to the TLS stack: `reqwest::Identity::from_pem` accepts a
/// certificate and a private key that have nothing to do with each other (verified), so a
/// response carrying somebody else's certificate would have been installed as this device's
/// own. The public key is rebuilt from the PKCS#8 document and compared to the
/// `subjectPublicKeyInfo` the certificate actually holds.
fn key_owns_certificate(cert: &Certificate, key_der: &[u8]) -> bool {
    let Ok(key_pair) = rcgen::KeyPair::try_from(key_der) else {
        return false;
    };
    let Ok((_label, key_spki)) = pem_rfc7468::decode_vec(key_pair.public_key_pem().as_bytes())
    else {
        return false;
    };
    let Ok(cert_spki) = cert.tbs_certificate.subject_public_key_info.to_der() else {
        return false;
    };
    key_spki.as_slice() == cert_spki.as_slice()
}

/// Check a returned certificate against this device's request and key.
///
/// `expected_serial` is the serial the authority acknowledged when the CSR was submitted,
/// and `key_der` the device private key in PKCS#8.
pub fn validate(pem: &str, expected_serial: &[u8], key_der: &[u8]) -> Result<CertSummary, String> {
    let summary = summarize(pem)?;
    let (_label, der) = pem_rfc7468::decode_vec(pem.as_bytes())
        .map_err(|e| format!("the authority did not return a PEM certificate: {e}"))?;
    let cert = Certificate::from_der(&der)
        .map_err(|e| format!("the certificate returned by the authority did not parse: {e}"))?;

    if !serials_match(
        cert.tbs_certificate.serial_number.as_bytes(),
        expected_serial,
    ) {
        return Err(format!(
            "the certificate returned has serial {}, but this device asked about {}",
            summary.serial,
            colon_hex(expected_serial)
        ));
    }

    if !key_owns_certificate(&cert, key_der) {
        return Err(
            "the certificate returned does not belong to this device's private key".to_string(),
        );
    }

    Ok(summary)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn serials_are_compared_as_magnitudes() {
        assert!(serials_match(&[0x01, 0x23], &[0x01, 0x23]));
        // DER prepends a zero to keep a high-bit serial positive; the authority stored the
        // magnitude, so both spellings have to match.
        assert!(serials_match(&[0x00, 0x8A, 0x23], &[0x8A, 0x23]));
        assert!(serials_match(&[0x8A, 0x23], &[0x00, 0x8A, 0x23]));
        assert!(!serials_match(&[0x01, 0x23], &[0x01, 0x24]));
        // Never match an empty expectation, which is what an unrecorded serial looks like.
        assert!(!serials_match(&[0x01, 0x23], &[]));
    }

    #[test]
    fn fingerprints_are_colon_separated_sha256() {
        let d = colon_hex(&[0xab, 0x0c]);
        assert_eq!(d, "AB:0C");
    }

    /// A certificate and key that actually go together, generated rather than pasted.
    fn test_identity() -> (String, Vec<u8>) {
        let kp = rcgen::KeyPair::generate().expect("test key");
        let mut params =
            rcgen::CertificateParams::new(vec!["device.test".to_string()]).expect("test params");
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "test device");
        let cert = params.self_signed(&kp).expect("self signed device");
        (cert.pem(), kp.serialize_der())
    }

    /// The check the app relies on before it agrees to be a certificate.
    #[test]
    fn a_certificate_must_match_the_serial_and_the_key() {
        let (pem, key) = test_identity();
        let (_label, der) = pem_rfc7468::decode_vec(pem.as_bytes()).unwrap();
        let cert = x509_cert::Certificate::from_der(&der).unwrap();
        let serial = cert.tbs_certificate.serial_number.as_bytes().to_vec();

        let summary = validate(&pem, &serial, &key).expect("the device's own certificate");
        assert_eq!(summary.serial, colon_hex(&serial));
        assert_eq!(summary.subject, "test device");
        assert_eq!(summary.fingerprint.matches(':').count(), 31);

        // A different serial, even one byte off, is not the request this device made.
        assert!(validate(&pem, &[0xAA, 0xBB], &key).is_err());

        // Somebody else's key must not be able to pair with this certificate.
        let other = rcgen::KeyPair::generate().expect("other key");
        assert!(validate(&pem, &serial, &other.serialize_der()).is_err());
    }

    /// A summary is displayable even for a certificate this device did not ask for, because
    /// the enrolled-certificate view uses it on what is already stored.
    #[test]
    fn summarize_reports_the_fields_a_holder_reads() {
        let (pem, _key) = test_identity();
        let s = summarize(&pem).expect("a real certificate");
        assert_eq!(s.subject, "test device");
        assert!(!s.issuer.is_empty());
        assert!(!s.not_before.is_empty());
        assert!(!s.not_after.is_empty());
        assert!(s.pem.contains("BEGIN CERTIFICATE"));
    }

    /// Anything that is not a certificate must be refused rather than stored; the old code
    /// wrote the response body in whatever it was.
    #[test]
    fn junk_is_not_a_certificate() {
        for junk in [
            "",
            "Your request is pending approval",
            "-----BEGIN CERTIFICATE-----\n",
        ] {
            assert!(summarize(junk).is_err(), "accepted {junk:?}");
        }
    }
}
