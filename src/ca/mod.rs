//! Handles certificate authority functionality

use std::sync::Arc;

use hyper::header::HeaderValue;
use strum::IntoEnumIterator;

use crate::{
    applets::{self, AppletTrait},
    utility::WebPageContext,
    webserver::{WebResponse, WebRouter},
};

mod main_page;
pub use main_page::*;
mod generate_csr;
pub use generate_csr::*;
mod privacy;
pub use privacy::*;

use cert_common::{oid::*, CertificateSigningMethod, HttpsSigningMethod};

/// The module for using a certificate authority
pub mod ca_common;
pub use ca_common::*;

#[derive(strum::FromRepr, Debug, PartialEq)]
#[repr(usize)]
enum AppletBuildStep {
    ListApplets,
    GetAppletElements,
    FinishAppletElement,
}

/// Handle a request submission for a certificate authority
async fn handle_ca_submit_request(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let mut valid_csr = false;
    let mut mycsr_pem = None;
    let mut serial: Option<String> = None;
    let mut smartcard_response = false;

    let f = s.post.form();
    if let Some(form) = f {
        if let Some(a) = form.get_first("smartcard") {
            smartcard_response = true;
        }
        match &ca.config.sign_method {
            CertificateSigningMethod::Https(_) => {
                if let Some(pem) = form.get_first("csr") {
                    mycsr_pem = Some(pem.to_owned());
                    let raw_csr = RawCsrRequest {
                        pem: pem.to_string(),
                    };
                    valid_csr = raw_csr.verify_request().is_ok();
                    if valid_csr {
                        use der::DecodePem;
                        // The request was just verified, but a certificate signing request
                        // that parses one way and not another is a customer's problem to be
                        // told about, not a reason to panic on the public submission page.
                        match x509_cert::request::CertReq::from_pem(pem) {
                            Ok(_cert) => {
                                let newid = ca.get_new_request_id().await;
                                let newserial = CaCertificateToBeSigned::calc_sn().0.to_vec();
                                if let Some(newid) = newid {
                                    let csrr = CsrRequest {
                                        cert: pem.to_string(),
                                        name: form
                                            .get_first("name")
                                            .unwrap_or_default()
                                            .to_string(),
                                        email: form
                                            .get_first("email")
                                            .unwrap_or_default()
                                            .to_string(),
                                        phone: form
                                            .get_first("phone")
                                            .unwrap_or_default()
                                            .to_string(),
                                        id: newid,
                                        sn: newserial.clone(),
                                    };
                                    // A serial is only shown to the requester when the request
                                    // actually reached storage; confirming one that was not saved
                                    // promises a lookup that will fail.
                                    if ca.save_csr(&csrr).await.is_err() {
                                        service::log::error!("Failed to store the submitted csr");
                                        valid_csr = false;
                                    }
                                } else {
                                    service::log::error!(
                                        "Could not allocate a request id for the submitted csr"
                                    );
                                    valid_csr = false;
                                }
                                if valid_csr {
                                    serial = Some(crate::utility::encode_hex(&newserial));
                                }
                            }
                            Err(e) => {
                                service::log::error!("Submitted csr would not parse: {e}");
                                valid_csr = false;
                            }
                        }
                    }
                }
            }
            CertificateSigningMethod::Ssh(_) => {
                // Every one of these fields comes from the request. A missing field or a
                // usage type outside the range of the enumeration used to panic here, which
                // made the public ssh submission page trivially unstable.
                let pubkey = form.get_first("pubkey").unwrap_or_default();
                let usage = match form
                    .get_first("usage-type")
                    .unwrap_or_default()
                    .parse::<u32>()
                {
                    Ok(u) => match ssh_key::certificate::CertType::try_from(u) {
                        Ok(t) => Some(t),
                        Err(_) => None,
                    },
                    Err(_) => None,
                };
                match usage {
                    Some(u) => {
                        let principals = form
                            .get_first("principals")
                            .unwrap_or_default()
                            .lines()
                            .map(|a| a.to_string())
                            .collect();
                        let newid = ca.get_new_request_id().await;
                        let newserial = CaCertificateToBeSigned::calc_sn().0.to_vec();
                        if let Some(newid) = newid {
                            let sshr = SshRequest {
                                pubkey: pubkey.to_string(),
                                principals,
                                usage: u.into(),
                                comment: form.get_first("comment").unwrap_or_default().to_string(),
                                name: form.get_first("name").unwrap_or_default().to_string(),
                                email: form.get_first("email").unwrap_or_default().to_string(),
                                phone: form.get_first("phone").unwrap_or_default().to_string(),
                                id: newid,
                                sn: newserial.clone(),
                            };
                            if ca.save_ssh_request(&sshr).await.is_ok() {
                                valid_csr = true;
                                serial = Some(crate::utility::encode_hex(&newserial));
                            } else {
                                service::log::error!("Failed to store the submitted ssh request");
                            }
                        } else {
                            service::log::error!(
                                "Could not allocate a request id for the submitted ssh request"
                            );
                        }
                    }
                    None => {
                        service::log::error!("Submitted ssh usage type is not valid");
                    }
                }
            }
        }
    }

    if !smartcard_response {
        let mut html = html::root::Html::builder();
        html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
            .body(|b| {
                if valid_csr {
                    b.text("Your request has been submitted").line_break(|f| f);
                    b.anchor(|ab| {
                        ab.text("View status of request");
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                ab.href(format!("?action=view_cert&serial={}", serial.unwrap()))
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                ab.href(format!("view_cert.rs?serial={}", serial.unwrap()))
                            }
                        };
                        ab
                    });
                    b.line_break(|lb| lb);
                } else {
                    b.text("Your request was considered invalid")
                        .line_break(|f| f);
                    if let Some(pem) = mycsr_pem {
                        // Echoed straight back to an anonymous caller. The renderer writes
                        // element text verbatim, so anything in here would execute in the
                        // submitter's own browser context.
                        b.preformatted_text(|c| c.text(crate::utility::escape_html(&pem)))
                            .line_break(|a| a);
                    }
                }
                b
            });
        let html = html.build();

        let response = hyper::Response::new("dummy");
        let (response, _dummybody) = response.into_parts();
        let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
        WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        }
    } else {
        let mut bm = Vec::new();
        if valid_csr {
            if let Some(serial) = serial {
                bm.push(("serial", serial));
            }
        }
        let bm2: Vec<(&str, &str)> = bm
            .as_slice()
            .iter()
            .map(|(i, a)| (*i, a.as_str()))
            .collect();
        let bm = url_encoded_data::stringify(bm2.as_slice());

        let response = hyper::Response::new("dummy");
        let (response, _dummybody) = response.into_parts();
        let body = http_body_util::Full::new(hyper::body::Bytes::from(bm));
        WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        }
    }
}

/// Minimal plain text response for handler failures that do not have a page of their own.
fn simple_error(
    s: &WebPageContext,
    status: hyper::http::StatusCode,
    message: &'static str,
) -> WebResponse {
    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();
    response.status = status;
    let body = http_body_util::Full::new(hyper::body::Bytes::from(message));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// The per authority pages read the authority name from a url segment, so the segment is
/// client supplied. A failed lookup logs and answers 404 instead of panicking on unwrap.
fn unknown_ca(s: &WebPageContext) -> WebResponse {
    service::log::warn!("No certificate authority matches page {:?}", s.page);
    simple_error(
        s,
        hyper::http::StatusCode::NOT_FOUND,
        "No such certificate authority.\n",
    )
}

/// Remote authorities are not implemented yet (the roadmap item in readme.md). These arms
/// used to be `todo!()`, which panicked the request thread; a misconfigured deployment now
/// answers 501 and says why in the log instead.
fn remote_not_implemented(s: &WebPageContext, name: &str) -> WebResponse {
    service::log::error!(
        "Certificate authority {name} is configured as remote, which is not implemented"
    );
    simple_error(
        s,
        hyper::http::StatusCode::NOT_IMPLEMENTED,
        "Remote certificate authorities are not implemented yet.\n",
    )
}

/// The page that allows users to submit a signing request.
pub async fn ca_submit_request(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_submit_request(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_submit_request(ca, &s).await,
    }
}

/// Handle the registration of the android app
///
/// The app posts its certificate signing request to this url, then polls the same url
/// with the serial number until the request is approved. The cgi binary provides the
/// same flow through the register_android action, see src/cgi.rs
async fn ca_register_android(s: WebPageContext) -> WebResponse {
    if s.get.contains_key("check") {
        ca_get_user_cert(s).await
    } else {
        ca_submit_request(s).await
    }
}

/// The main landing page for a pki object
async fn pki_main_page(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    service::log::debug!("Proxy is \"{}\"", s.proxy);
    if let PkiInstance::Pki(pki) = std::ops::DerefMut::deref_mut(&mut pki) {
        let mut html = html::root::Html::builder();
        html.head(|h| {
            h.meta(|m| m.charset("UTF-8"));
            h.link(|h| {
                h.href(format!("{}css/ca.css", s.proxy))
                    .rel("stylesheet")
                    .media("all")
            });
            h.link(|h| {
                h.href(format!("{}css/ca-mobile.css", s.proxy))
                    .rel("stylesheet")
                    .media("screen and (max-width: 640px)")
            });
            h.title(|t| t.text("PKI"))
        })
        .body(|b| {
            b.text("This is the pki page").line_break(|a| a);
            for (name, ca) in &pki.all_ca {
                service::log::debug!("Root name \"{}\"", name);
                b.thematic_break(|a| a);
                let validity = ca.get_validity();
                if let Some(valid) = validity {
                    if let Ok(duration) = valid
                        .not_after
                        .to_system_time()
                        .duration_since(valid.not_before.to_system_time())
                    {
                        b.text(format!(
                            "{}: Valid for {} days from {} to {}",
                            name,
                            duration.as_secs() / 86400,
                            valid.not_before,
                            valid.not_after
                        ))
                        .line_break(|a| a);
                    } else {
                        b.text(format!(
                            "{}: Valid for ??? days from {} to {}",
                            name, valid.not_before, valid.not_after
                        ))
                        .line_break(|a| a);
                    }
                }
                if let Ok(cert) = ca.root_cert_ref() {
                    b.text(format!("CERT TYPE {:?}", cert.algorithm()))
                        .line_break(|a| a);
                }

                b.anchor(|ab| {
                    ab.text("Visit this CA");
                    ab.href(format!("{}pki/{}/ca", s.proxy, name));
                    ab
                })
                .line_break(|lb| lb);
            }
            b.anchor(|ab| {
                ab.text("Privacy Statement");
                ab.href(format!("{}pki/privacy.rs", s.proxy));
                ab
            })
            .line_break(|lb| lb);
            b
        });
        let html = html.build();

        let response = hyper::Response::new("dummy");
        let (response, _dummybody) = response.into_parts();
        let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
        WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie,
        }
    } else {
        let response = hyper::Response::new("dummy");
        let (response, body) = response.into_parts();
        WebResponse {
            response: hyper::http::Response::from_parts(response, body.into()),
            cookie: s.logincookie,
        }
    }
}

///The page that redirects to the pki main page without a trailing /
async fn pki_main_page2(s: WebPageContext) -> WebResponse {
    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    response.status = hyper::http::StatusCode::from_u16(302).unwrap();
    let url = match &s.pki_type {
        SimplifiedPkiConfigurationEnum::AddedCa => format!("{}ca", s.proxy),
        SimplifiedPkiConfigurationEnum::Pki => format!("{}pki", s.proxy),
        SimplifiedPkiConfigurationEnum::Ca => format!("{}ca", s.proxy),
    };
    service::log::debug!("Redirect1 to {}", url);
    response
        .headers
        .insert("Location", HeaderValue::from_str(&url).unwrap());

    let body = http_body_util::Full::new(hyper::body::Bytes::from("I am GRooT?"));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie,
    }
}

/// Parse the public key and return a string that describes the key
fn public_key_readable(pk: x509_cert::spki::SubjectPublicKeyInfoOwned) -> String {
    use der::referenced::OwnedToRef;
    use der::Encode;
    let oid = pk.algorithm.oid;
    let oid = cert_common::oid::Oid::from(oid);
    if oid == *cert_common::oid::OID_PKCS1_RSA_ENCRYPTION {
        let rsa = rsa::RsaPublicKey::try_from(pk.owned_to_ref()).ok();
        if let Some(rsa) = rsa {
            use rsa::traits::PublicKeyParts;
            let rsa: rsa::RsaPublicKey = rsa;
            format!("RSA {}-bit", rsa.n().bits())
        } else {
            "Unknown".to_string()
        }
    } else {
        "Unknown".to_string()
    }
}

/// Describe the signature algorithm in human readable fashion
/// Check a parsed certificate signing request against what this authority is willing to
/// issue to a customer.
///
/// The request is honored almost verbatim downstream: the subject, the subject alternative
/// names and the extended key usages all come out of the request itself. Two of the usages a
/// requester can ask for are not merely a policy question, they damage the authority that
/// issues them:
///
/// * `anyExtendedKeyUsage` makes the key usage extension a no-op, so the certificate is
///   accepted for every purpose the relying party knows about, including ones this
///   authority never intended to vouch for.
/// * `ocspSigning` makes the holder a delegated responder for this authority. Anyone holding
///   such a certificate can sign assertions that a revoked certificate is still good.
///
/// Basic constraints cannot be smuggled through here, the request parser rejects any
/// extension it does not specifically understand, but `is_ca` is pinned anyway so that a
/// change upstream cannot quietly turn customer issuance into sub-certificate-authority
/// minting.
fn csr_policy_check(csr: &mut rcgen::CertificateSigningRequestParams) -> Result<(), String> {
    csr.params.is_ca = rcgen::IsCa::NoCa;
    for eku in &csr.params.extended_key_usages {
        match eku {
            rcgen::ExtendedKeyUsagePurpose::Any => {
                return Err("the request asked for anyExtendedKeyUsage".to_string());
            }
            rcgen::ExtendedKeyUsagePurpose::OcspSigning => {
                return Err("the request asked for ocspSigning".to_string());
            }
            _ => {}
        }
    }
    Ok(())
}

fn signature_readable(sig: &x509_cert::spki::AlgorithmIdentifierOwned) -> String {
    let oid = sig.oid;
    let oid = cert_common::oid::Oid::from(oid);
    if oid == *cert_common::oid::OID_PKCS1_SHA1_RSA_ENCRYPTION {
        "SHA1 with RSA".to_string()
    } else if oid == *cert_common::oid::OID_PKCS1_SHA256_RSA_ENCRYPTION {
        "SHA256 with RSA".to_string()
    } else {
        "Unknown".to_string()
    }
}

fn general_name_to_string(n: &x509_cert::ext::pkix::name::GeneralName) -> Option<String> {
    match n {
        x509_cert::ext::pkix::name::GeneralName::OtherName(_a) => {
            Some("OtherName unparsed".to_string())
            //return Err(());
        }
        x509_cert::ext::pkix::name::GeneralName::Rfc822Name(_a) => {
            Some("Rfc822Name unparsed".to_string())
            //return Err(());
        }
        x509_cert::ext::pkix::name::GeneralName::DnsName(a) => {
            let s: &str = a.as_ref();
            Some(s.to_string())
        }
        x509_cert::ext::pkix::name::GeneralName::DirectoryName(_a) => {
            Some("DirectoryName unparsed".to_string())
            //return Err(());
        }
        x509_cert::ext::pkix::name::GeneralName::EdiPartyName(_a) => {
            Some("EdiPartyName unparsed".to_string())
            //return Err(());
        }
        x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(a) => {
            let s: &str = a.as_ref();
            Some(s.to_string())
        }
        x509_cert::ext::pkix::name::GeneralName::IpAddress(a) => {
            String::from_utf8(a.as_bytes().to_vec())
                .map_err(|_| ())
                .ok()
        }
        x509_cert::ext::pkix::name::GeneralName::RegisteredId(_a) => {
            Some("RegisteredId unparsed".to_string())
            //return Err(());
        }
    }
}

/// The actual page function for the add applet form
async fn handle_ca_add_applet_form(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    // Creating an applet allocates storage in the authority's database and defines a key
    // and access-control policy that later card operations trust. None of the three steps
    // carried an authorization check, so an unauthenticated request could insert applets
    // without limit and pre-seed the state the card subsystem reads.
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }
    if !admin {
        let mut html = html::root::Html::builder();
        html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
            .body(|b| {
                b.text("You are not allowed to create applets")
                    .line_break(|a| a)
            });
        let html = html.build();

        let response = hyper::Response::new("dummy");
        let (mut response, _dummybody) = response.into_parts();
        response.status = hyper::http::StatusCode::FORBIDDEN;
        let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
        return WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        };
    }

    let mut step = 0;
    let f = s.post.form();
    if let Some(form) = f {
        if let Some(a) = form.get_first("step") {
            if let Ok(v) = a.parse::<usize>() {
                step = v;
            }
        }
    }
    let Some(step) = AppletBuildStep::from_repr(step) else {
        let response = hyper::Response::new("dummy");
        let (response, _dummybody) = response.into_parts();
        let body = http_body_util::Full::new(hyper::body::Bytes::from("Invalid step"));
        return WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        };
    };
    let mut html = html::root::Html::builder();
    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())));
    match step {
        AppletBuildStep::ListApplets => {
            let mut applets = Vec::new();
            for a in crate::applets::AppletInstance::iter() {
                applets.push(a);
            }
            html.body(|b| {
                b.text("Select applet type");
                b.line_break(|a| a);
                for a in applets {
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", AppletBuildStep::GetAppletElements as usize))
                        });
                        f.input(|i| {
                            i.type_("hidden")
                                .name("applet_config")
                                .value(crate::utility::build_toml_string(&a))
                        });
                        f.button(|b| b.text(format!("{}", a.name())));
                        f
                    });
                    b.line_break(|lb| lb);
                }
                b
            });
        }
        AppletBuildStep::GetAppletElements => {
            let f = s.post.form();
            if let Some(form) = f {
                if let Some(a) = form.get_first("applet_config") {
                    if let Some(applet) = crate::utility::decode_toml_string(a) {
                        let mut applet: crate::applets::AppletInstance = applet;
                        applet.html_form(&mut html, |fb| {
                            fb.method("POST");
                            fb.input(|i| {
                                i.type_("hidden").name("step").value(format!(
                                    "{}",
                                    AppletBuildStep::FinishAppletElement as usize
                                ))
                            });
                            fb.input(|i| {
                                i.type_("hidden")
                                    .name("applet_config")
                                    .value(crate::utility::build_toml_string(&applet))
                            });
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    fb.input(|ib| {
                                        ib.type_("hidden").name("action").value("add_applet")
                                    });
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    fb.action("ca/add_applet.rs");
                                }
                            }
                        });
                    } else {
                        html.body(|b| b.text("Invalid form data"));
                    }
                } else {
                    html.body(|b| b.text("Invalid form data"));
                }
            } else {
                html.body(|b| b.text("Invalid form data"));
            }
        }
        AppletBuildStep::FinishAppletElement => {
            let f = s.post.form();
            if let Some(form) = f {
                if let Some(a) = form.get_first("applet_config") {
                    if let Some(applet) = crate::utility::decode_toml_string(a) {
                        let mut applet: crate::applets::AppletInstance = applet;
                        applet.apply_form_data(form);
                        match ca.insert_new_applet(applet).await {
                            Ok(_) => {
                                html.body(|b| {
                                    b.text("Applet created");
                                    b.line_break(|a| a);
                                    b.anchor(|ab| {
                                        ab.text("Back to main page");
                                        ab.href("?");
                                        ab
                                    });
                                    b
                                });
                            }
                            Err(_) => {
                                html.body(|b| {
                                    b.text("Failed to create applet");
                                    b.line_break(|a| a);
                                    b.anchor(|ab| {
                                        ab.text("Back to main page");
                                        ab.href("?");
                                        ab
                                    });
                                    b
                                });
                            }
                        }
                    } else {
                        html.body(|b| b.text("Invalid form data"));
                    }
                } else {
                    html.body(|b| b.text("Invalid form data"));
                }
            } else {
                html.body(|b| b.text("Invalid form data"));
            }
        }
    }
    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

///The page for showing an add applet form
pub async fn ca_add_applet_form(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_add_applet_form(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_add_applet_form(ca, &s).await,
    }
}

/// The actual page function for the add applet form
async fn handle_ca_view_applet(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let mut applet_id = 0;
    if let Some(applet_id_s) = s.get.get("id") {
        if let Ok(v) = applet_id_s.parse::<i64>() {
            applet_id = v;
        } else {
            let response = hyper::Response::new("dummy");
            let (response, _dummybody) = response.into_parts();
            let body = http_body_util::Full::new(hyper::body::Bytes::from("Invalid applet 1"));
            return WebResponse {
                response: hyper::http::Response::from_parts(response, body),
                cookie: s.logincookie.clone(),
            };
        }
    } else {
        let response = hyper::Response::new("dummy");
        let (response, _dummybody) = response.into_parts();
        let body = http_body_util::Full::new(hyper::body::Bytes::from("Invalid applet 2"));
        return WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        };
    }
    let mut html = html::root::Html::builder();
    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())));
    if let Some(userid) = ca.get_current_user(&s.user_certs).await {
        if let Some(mut applet) = ca.medium.retrieve_applet(applet_id).await {
            applet
                .run_applet(&mut html, applet_id, userid, ca, s, |fb| {
                    fb.method("POST");
                    fb.input(|i| i.type_("hidden").name("id").value(format!("{applet_id}")));
                    match s.delivery {
                        crate::main_config::PageDelivery::Cgi => {
                            fb.input(|i| i.type_("hidden").name("action").value("view_applet"));
                        }
                        crate::main_config::PageDelivery::DedicatedServer => {
                            fb.action("ca/view_applet.rs");
                        }
                    }
                })
                .await;
        } else {
            let response = hyper::Response::new("dummy");
            let (response, _dummybody) = response.into_parts();
            let body = http_body_util::Full::new(hyper::body::Bytes::from("Invalid applet 3"));
            return WebResponse {
                response: hyper::http::Response::from_parts(response, body),
                cookie: s.logincookie.clone(),
            };
        }
    } else {
        let response = hyper::Response::new("dummy");
        let (response, _dummybody) = response.into_parts();
        let body = http_body_util::Full::new(hyper::body::Bytes::from("Invalid applet 4"));
        return WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        };
    }

    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

///The page for showing an add applet form
pub async fn ca_view_applet(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_view_applet(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_view_applet(ca, &s).await,
    }
}

/// The page that triggers web server early exit
async fn handle_ca_test_exit(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    if let Some(shutdown) = &ca.shutdown {
        let _ = shutdown.send(());
    }
    let mut html = html::root::Html::builder();
    html.head(|h| h).body(|b| {
        b.ordered_list(|ol| {
            for name in ["I", "am", "groot"] {
                ol.list_item(|li| li.text(name));
            }
            ol
        })
    });
    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// The page that triggers web server early exit
async fn ca_test_exit(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_test_exit(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_test_exit(ca, &s).await,
    }
}

/// Redirect to the main ca page
async fn handle_ca_main_page2(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let pki = ca.config.get_pki_name();

    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    response.status = hyper::http::StatusCode::from_u16(302).unwrap();
    let url = match &s.pki_type {
        SimplifiedPkiConfigurationEnum::AddedCa => s.get_absolute_url(pki, "ca"),
        SimplifiedPkiConfigurationEnum::Pki => s.get_absolute_url(pki, "ca"),
        SimplifiedPkiConfigurationEnum::Ca => s.get_absolute_url(pki, "ca"),
    };

    service::log::debug!("Redirect2 to {}", url);
    response
        .headers
        .insert("Location", HeaderValue::from_str(&url).unwrap());

    let body = http_body_util::Full::new(hyper::body::Bytes::from("I am GRooT?"));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

///The page that redirects to the ca main page without a trailing /
async fn ca_main_page2(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_main_page2(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_main_page2(ca, &s).await,
    }
}

/// The subject of the client certificate presented for this request. Used as the
/// actor field of an audit record; authorization has already happened against the
/// whole certificate, so any presented certificate identifies the caller well
/// enough to record.
pub(crate) fn caller_identity(s: &WebPageContext) -> String {
    match s.user_certs.all_certs().first() {
        Some(cert) => {
            let rdn: Vec<String> = cert
                .tbs_certificate
                .subject
                .0
                .iter()
                .map(|l| l.to_string())
                .collect();
            rdn.join(",")
        }
        None => "no client certificate".to_string(),
    }
}

/// Reject a specified request for a certificate authority
async fn handle_ca_revoke_certificate(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let pki = ca.config.get_pki_name().to_owned();
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }
    let actor = caller_identity(s);

    let mut allowed_to_revoke = false;

    if admin {
        allowed_to_revoke = true;
    }

    let mut revoked = false;

    if !allowed_to_revoke {
        service::log::warn!(
            "Refused a revocation request on {} (caller presented no admin certificate)",
            ca.config.get_pki_name()
        );
        // The serial the caller was reaching for, if the form carried one; `form`
        // hands out borrowed text, so it is owned before the audit write.
        let refused_serial = s
            .post
            .form()
            .and_then(|f| f.get_first("serial").map(|serial| serial.to_string()));
        ca.audit_record(
            s,
            &actor,
            "revoke",
            refused_serial.as_deref(),
            "refused: no admin certificate",
        )
        .await;
    }

    if allowed_to_revoke {
        let p = &s.post;
        if let Some(form) = p.form() {
            if let Some(serialhex) = form.get_first("serial") {
                let serial: Result<Vec<u8>, std::num::ParseIntError> =
                    crate::utility::decode_hex(serialhex);
                if let Ok(serial) = serial {
                    if let Some(reasona) = form.get_first("reason") {
                        if let Ok(reason) = reasona.parse::<u8>() {
                            let form_data = ca_common::RevokeFormData { serial, reason };
                            revoked = ca.revoke_certificate(form_data).await.is_ok();
                            service::log::info!(
                                "Revoke reason {reason} on serial {serialhex} on {} {}",
                                ca.config.get_pki_name(),
                                if revoked { "succeeded" } else { "FAILED" }
                            );
                            ca.audit_record(
                                s,
                                &actor,
                                "revoke",
                                Some(serialhex),
                                if revoked { "ok" } else { "failed" },
                            )
                            .await;
                        }
                    }
                }
            }
        }
    }

    let mut html = html::root::Html::builder();

    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
        .body(|b| {
            if !allowed_to_revoke {
                b.text("You are not allowed to revoke this certificate")
                    .line_break(|a| a);
            } else {
                if revoked {
                    b.text("Certificate revoked").line_break(|a| a);
                } else {
                    b.text("Failed to revoke certificate").line_break(|a| a);
                }
                match s.delivery {
                    crate::main_config::PageDelivery::Cgi => {
                        b.anchor(|ab| {
                            ab.text("Back to all certificates");
                            ab.href("?action=view_all_certs");
                            ab
                        })
                        .line_break(|a| a);
                    }
                    crate::main_config::PageDelivery::DedicatedServer => {
                        b.anchor(|ab| {
                            ab.text("Back to all certificates");
                            ab.href("./view_all_certs.rs");
                            ab
                        })
                        .line_break(|a| a);
                    }
                }

                b.anchor(|ab| {
                    ab.text("Back to main page");
                    ab.href("?");
                    ab
                })
                .line_break(|a| a);
            }
            b
        });
    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Reject a specified request for a certificate authority
async fn handle_ca_reject_request(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let pki = ca.config.get_pki_name().to_owned();
    let mut csr_check = Err(CertificateSigningError::CsrDoesNotExist);

    let mut myserial = String::new();

    // Rejecting a request is an operator action. Without this check anyone who learns a
    // pending request's serial could destroy that customer's request and replace the
    // reason text the customer is shown.
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    if !admin {
        ca.audit_record(
            s,
            &caller_identity(s),
            "reject",
            s.get.get("serial").map(String::as_str),
            "refused: no admin certificate",
        )
        .await;
        let mut html = html::root::Html::builder();
        html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
            .body(|b| {
                b.text("You are not allowed to reject this request")
                    .line_break(|a| a)
            });
        let html = html.build();

        let response = hyper::Response::new("dummy");
        let (mut response, _dummybody) = response.into_parts();
        response.status = hyper::http::StatusCode::FORBIDDEN;
        let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
        return WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        };
    }

    if let Some(serialhex) = s.get.get("serial") {
        let serial: Result<Vec<u8>, std::num::ParseIntError> =
            crate::utility::decode_hex(serialhex.as_str());
        if let Ok(serial) = serial {
            let reject = s
                .get
                .get("rejection")
                .cloned()
                .unwrap_or_else(|| "No reason given".to_string());
            csr_check = match &ca.config.sign_method {
                CertificateSigningMethod::Https(_) => {
                    ca.reject_csr_by_serial(serial, &reject).await
                }
                CertificateSigningMethod::Ssh(_) => {
                    ca.reject_ssh_request_by_serial(serial, &reject).await
                }
            };
            service::log::info!(
                "Rejection of request serial {serialhex} on {} {}",
                ca.config.get_pki_name(),
                if csr_check.is_ok() {
                    "recorded"
                } else {
                    "FAILED"
                }
            );
            ca.audit_record(
                s,
                &caller_identity(s),
                "reject",
                Some(serialhex.as_str()),
                if csr_check.is_ok() { "ok" } else { "failed" },
            )
            .await;
        }
    }

    let mut html = html::root::Html::builder();

    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
        .body(|b| {
            match csr_check {
                Ok(_der) => {
                    b.text("The request has been rejected").line_break(|a| a);
                }
                Err(e) => match e {
                    CertificateSigningError::CsrDoesNotExist => {
                        b.text("The certificate signing request does not exist")
                            .line_break(|a| a);
                    }
                    CertificateSigningError::FailedToDeleteRequest => {
                        b.text("Unable to delete request").line_break(|a| a);
                    }
                    CertificateSigningError::UnableToSign => {
                        b.text("Unable to sign request").line_break(|a| a);
                    }
                    CertificateSigningError::UndecipherableX509Generated => {
                        b.text("The generated certificate was garbage")
                            .line_break(|a| a);
                    }
                },
            }
            match s.delivery {
                crate::main_config::PageDelivery::Cgi => {
                    b.anchor(|ab| {
                        ab.text("List pending requests");
                        ab.href("?action=list_pending_requests");
                        ab
                    });
                }
                crate::main_config::PageDelivery::DedicatedServer => {
                    b.anchor(|ab| {
                        ab.text("List pending requests");
                        ab.href("ca/list.rs");
                        ab
                    });
                }
            }
            b.line_break(|lb| lb);
            b
        });
    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Reject a csr with a specified reason
pub async fn ca_reject_request(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_reject_request(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_reject_request(ca, &s).await,
    }
}

/// Revoke a certificate
pub async fn ca_revoke_certificate(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_revoke_certificate(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_revoke_certificate(ca, &s).await,
    }
}

/// Sign a specified request for a certificate authority
async fn handle_ca_sign_request(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    let mut csr_check = Err(CertificateSigningError::CsrDoesNotExist);
    if admin {
        if let Some(serialhex) = s.get.get("serial") {
            let serial: Result<Vec<u8>, std::num::ParseIntError> =
                crate::utility::decode_hex(serialhex.as_str());
            if let Ok(serial) = serial {
                match &ca.config.sign_method {
                    CertificateSigningMethod::Https(_) => {
                        if let Some(csrr) = ca.get_csr_by_serial(serial.clone()).await {
                            use der::Encode;
                            let parsed = der::Document::from_pem(&csrr.cert)
                                .map(|(_label, doc)| doc.to_der())
                                .map_err(|_| ());
                            match parsed {
                                Ok(Ok(der)) => {
                                    let csr_der =
                                        rustls_pki_types::CertificateSigningRequestDer::from(der);
                                    match rcgen::CertificateSigningRequestParams::from_der(&csr_der)
                                    {
                                        Ok(mut csr) => {
                                            // Never hand a customer a certificate that
                                            // outranks the authority that issued it.
                                            if let Err(e) = csr_policy_check(&mut csr) {
                                                service::log::error!(
                                                    "Refusing to sign a request that violates \
                                                     the issuance policy: {}",
                                                    e
                                                );
                                                csr_check =
                                                    Err(CertificateSigningError::UnableToSign);
                                            } else {
                                                service::log::info!(
                                                    "Ready to sign request serial {} on {}",
                                                    crate::utility::encode_hex(&serial),
                                                    ca.config.get_pki_name()
                                                );
                                                match ca.root_ca_cert() {
                                                    Ok(ca_cert) => {
                                                        if let CertificateSigningMethod::Https(m) =
                                                            ca.config.sign_method
                                                        {
                                                            let cert_to_sign =
                                                                CaCertificateToBeSigned {
                                                                    algorithm: m,
                                                                    medium: ca.medium.clone(),
                                                                    csr,
                                                                    keypair: None,
                                                                    name: "".into(),
                                                                    serial: serial.clone(),
                                                                };
                                                            match ca_cert.sign_csr(
                                                                cert_to_sign,
                                                                ca,
                                                                serial.clone(),
                                                                time::Duration::days(365),
                                                            ) {
                                                                Some(cert) => {
                                                                    let der = cert.contents();
                                                                    if let Ok(der) = der {
                                                                        if let Some(id) = ca
                                                                            .get_id_from_serial(
                                                                                serial.clone(),
                                                                            )
                                                                            .await
                                                                        {
                                                                            if ca
                                                                                .issue_certificate(
                                                                                    id, &der,
                                                                                )
                                                                                .await
                                                                                .is_ok()
                                                                            {
                                                                                csr_check = Ok(der);
                                                                            }
                                                                        }
                                                                    }
                                                                }
                                                                None => {
                                                                    service::log::error!(
                                                                        "Unable to sign the csr"
                                                                    );
                                                                    csr_check = Err(
                                                                        CertificateSigningError::
                                                                            UnableToSign,
                                                                    );
                                                                }
                                                            }
                                                        }
                                                    }
                                                    Err(e) => {
                                                        service::log::error!(
                                                            "No ca certificate available to sign \
                                                             with: {:?}",
                                                            e
                                                        );
                                                        csr_check = Err(
                                                            CertificateSigningError::UnableToSign,
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        Err(e) => {
                                            service::log::error!(
                                                "Error decoding csr to sign: {:?}",
                                                e
                                            );
                                            csr_check = Err(CertificateSigningError::UnableToSign);
                                        }
                                    }
                                }
                                _ => {
                                    service::log::error!("Stored csr could not be read as pem");
                                    csr_check = Err(CertificateSigningError::UnableToSign);
                                }
                            }
                        }
                    }
                    CertificateSigningMethod::Ssh(_) => {
                        if let Some(sshr) = ca.get_ssh_request_by_serial(serial.clone()).await {
                            let signed = ca.root_ca_cert().ok().and_then(|ca_cert| {
                                ca_cert.sign_ssh_request(
                                    &sshr,
                                    &serial,
                                    time::Duration::days(ca.config.days as i64),
                                )
                            });
                            match signed {
                                Some(cert) => {
                                    service::log::info!("Ready to save the signed ssh certificate");
                                    // Ssh certificates are stored in openssh format, not der
                                    let contents = cert.contents();
                                    if let Ok(contents) = contents {
                                        if let Some(id) =
                                            ca.get_id_from_serial(serial.clone()).await
                                        {
                                            if ca.issue_ssh_certificate(id, &contents).await.is_ok()
                                            {
                                                csr_check = Ok(contents);
                                            }
                                        }
                                    }
                                }
                                None => {
                                    service::log::error!("Error signing ssh request");
                                    csr_check = Err(CertificateSigningError::UnableToSign);
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    // One audit record for every trip through this endpoint, whether the signing
    // succeeded, was refused, or failed halfway. `csr_check` is the final word on
    // the outcome at this point.
    {
        let action = match &ca.config.sign_method {
            CertificateSigningMethod::Https(_) => "issue",
            CertificateSigningMethod::Ssh(_) => "issue-ssh",
        };
        let result = if !admin {
            "refused: no admin certificate"
        } else if csr_check.is_ok() {
            "ok"
        } else {
            "failed"
        };
        ca.audit_record(
            s,
            &caller_identity(s),
            action,
            s.get.get("serial").map(String::as_str),
            result,
        )
        .await;
    }

    let mut html = html::root::Html::builder();

    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
        .body(|b| {
            match csr_check {
                Ok(_der) => {
                    b.text("The request has been signed").line_break(|a| a);
                }
                Err(e) => match e {
                    CertificateSigningError::CsrDoesNotExist => {
                        b.text("The certificate signing request does not exist")
                            .line_break(|a| a);
                    }
                    CertificateSigningError::FailedToDeleteRequest => {
                        b.text("Failed to delete request").line_break(|a| a);
                    }
                    CertificateSigningError::UnableToSign => {
                        b.text("Unable to sign request").line_break(|a| a);
                    }
                    CertificateSigningError::UndecipherableX509Generated => {
                        b.text("The generated certificate was garbage")
                            .line_break(|a| a);
                    }
                },
            }
            match s.delivery {
                crate::main_config::PageDelivery::Cgi => {
                    b.anchor(|ab| {
                        ab.text("List pending requests");
                        ab.href("?action=list_pending_requests");
                        ab
                    });
                }
                crate::main_config::PageDelivery::DedicatedServer => {
                    b.anchor(|ab| {
                        ab.text("List pending requests");
                        ab.href("ca/list.rs");
                        ab
                    });
                }
            }
            b.line_break(|lb| lb);
            b
        });
    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// A page to sign a single request.
pub async fn ca_sign_request(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_sign_request(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_sign_request(ca, &s).await,
    }
}

/// Get the pending signing requests for a certificate authority
async fn handle_ca_list_https_requests(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    let csrr = if let Some(serialhex) = s.get.get("serial") {
        let serial: Result<Vec<u8>, std::num::ParseIntError> =
            crate::utility::decode_hex(serialhex.as_str());
        if let Ok(serial) = serial {
            ca.get_csr_by_serial(serial).await
        } else {
            None
        }
    } else {
        None
    };

    // Reading every pending request is operator work. This page is reachable without a
    // certificate, and the scan loads the pem of every request in the system while holding
    // the one lock that serialises the whole authority, so it only runs for an operator now.
    let mut csr_list: Vec<(CsrRequest, Vec<u8>)> = Vec::new();
    if admin {
        ca.csr_processing(|_index, csr, serial| {
            csr_list.push((csr, serial));
        })
        .await;
    }

    let mut html = html::root::Html::builder();
    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())));
    html.body(|b| {
        b.division(|d| {
            d.class("container");

            d.header(|h| {
                h.division(|logo_div| {
                    logo_div.class("logo");
                    logo_div.division(|d| d.class("logo-icon").text("🔐"));
                    logo_div.division(|d| d.class("logo-text")
                        .heading_1(|h|h.text("Certificate Authority"))
                        .paragraph(|p|p.text("Admin Portal")));
                    logo_div
                });
                h.division(|header_actions| {
                    header_actions.class("header-actions");
                    header_actions.division(|user_profile| {
                        user_profile.class("user-profile")
                            .division(|user_avatar| {
                                user_avatar.class("user-avatar").text("AD")
                            })
                            .division(|div| {
                                div.division(|div| div.style("font-weight: 600; font-size: 14px;").text("Admin User"))
                                    .division(|div|div.style("font-size: 12px; color: #718096;").text("Super Admin"))
                            })
                    });
                    header_actions
                });
                h
            });

            // Main content area
            d.division(|content| {
                content.class("content-area");

                if admin {
                    if let Some(serial) = s.get.get("serial") {
                        // Single CSR Detail View
                        if let Some(csrr) = csrr {
                            let serials = crate::utility::encode_hex(&csrr.sn);
                            use der::DecodePem;
                            let csr = x509_cert::request::CertReq::from_pem(&csrr.cert);
                            if let Ok(csr) = csr {
                                let csr_names: Vec<String> = csr
                                    .info
                                    .subject
                                    .0
                                    .iter()
                                    .map(|n| format!("{}", n))
                                    .collect();
                                let t = csr_names.join(", ");

                                // Page header
                                content.division(|header| {
                                    header.class("page-header");
                                    header.heading_2(|h2| {
                                        h2.class("page-title").text("Review Certificate Request")
                                    });
                                    header.anchor(|a| {
                                        a.class("btn btn-secondary").text("← Back to All Requests");
                                        match s.delivery {
                                            crate::main_config::PageDelivery::Cgi => {
                                                a.href("?")
                                            }
                                            crate::main_config::PageDelivery::DedicatedServer => {
                                                a.href("list.rs")
                                            }
                                        };
                                        a
                                    });
                                    header
                                });

                                // CSR Card
                                content.division(|card| {
                                    card.class("csr-card");

                                    // Header section
                                    card.division(|header| {
                                        header.class("csr-header");
                                        header.division(|subject| {
                                            subject
                                                .class("csr-subject")
                                                .text(crate::utility::escape_html(&t))
                                        });
                                        header
                                    });

                                    // Requestor Information
                                    card.division(|info| {
                                        info.class("section-title").text("Requestor Information")
                                    });

                                    card.division(|row| {
                                        row.class("info-row");
                                        row.division(|label| label.class("info-label").text("Name:"));
                                        row.division(|value| {
                                            value
                                                .class("info-value")
                                                .text(crate::utility::escape_html(&csrr.name))
                                        });
                                        row
                                    });

                                    card.division(|row| {
                                        row.class("info-row");
                                        row.division(|label| label.class("info-label").text("Email:"));
                                        row.division(|value| {
                                            value
                                                .class("info-value")
                                                .text(crate::utility::escape_html(&csrr.email))
                                        });
                                        row
                                    });

                                    card.division(|row| {
                                        row.class("info-row");
                                        row.division(|label| label.class("info-label").text("Phone:"));
                                        row.division(|value| {
                                            value
                                                .class("info-value")
                                                .text(crate::utility::escape_html(&csrr.phone))
                                        });
                                        row
                                    });

                                    // Certificate Attributes
                                    let has_attributes = !csr.info.attributes.is_empty();
                                    if has_attributes {
                                        card.division(|title| {
                                            title.class("section-title").text("Certificate Attributes")
                                        });

                                        card.division(|attr_container| {
                                            attr_container.class("attribute-list");

                                            for attr in csr.info.attributes.iter() {
                                                for p in attr.values.iter() {
                                                    let pa = cert_common::CsrAttribute::with_oid_and_any(
                                                        Oid::from_const(attr.oid),
                                                        p.to_owned(),
                                                    );
                                                    if let Some(pa) = pa {
                                                        match pa {
                                                            cert_common::CsrAttribute::ExtendedKeyUsage(ek) => {
                                                                for key_use in ek {
                                                                    attr_container.division(|item| {
                                                                        item.class("attribute-item")
                                                                            .text(format!("Usage: {:?}", key_use))
                                                                    });
                                                                }
                                                            }
                                                            cert_common::CsrAttribute::ChallengePassword(p) => {
                                                                attr_container.division(|item| {
                                                                    item.class("attribute-item")
                                                                        .text(format!("Challenge Password: {}", p))
                                                                });
                                                            }
                                                            cert_common::CsrAttribute::UnstructuredName(n) => {
                                                                attr_container.division(|item| {
                                                                    item.class("attribute-item")
                                                                        .text(format!("Challenge Name: {}", n))
                                                                });
                                                            }
                                                            cert_common::CsrAttribute::Unrecognized(oid, _a) => {
                                                                attr_container.division(|item| {
                                                                    item.class("attribute-item")
                                                                        .text(format!("Unrecognized Attribute: {:?}", oid))
                                                                });
                                                            }
                                                        }
                                                    } else {
                                                        attr_container.division(|item| {
                                                            item.class("attribute-item")
                                                                .text(format!("Attribute {} not processed", attr.oid))
                                                        });
                                                    }
                                                }
                                            }
                                            attr_container
                                        });
                                    }

                                    // Action buttons
                                    card.division(|actions| {
                                        actions.class("action-section");
                                        actions.anchor(|a| {
                                            a.class("btn btn-primary").text("✅ Sign This Request");
                                            match s.delivery {
                                                crate::main_config::PageDelivery::Cgi => {
                                                    a.href(format!("?action=request_sign&serial={}", serials))
                                                }
                                                crate::main_config::PageDelivery::DedicatedServer => {
                                                    a.href(format!("request_sign.rs?serial={}", serials))
                                                }
                                            };
                                            a
                                        });
                                        actions
                                    });

                                    card
                                });

                                // Rejection Form
                                content.division(|reject_container| {
                                    reject_container.class("reject-form");
                                    reject_container.division(|title| {
                                        title.class("section-title").text("Reject Request")
                                    });
                                    reject_container.form(|f| {
                                        match s.delivery {
                                            crate::main_config::PageDelivery::Cgi => {
                                                f.input(|i| {
                                                    i.type_("hidden")
                                                        .id("action")
                                                        .name("action")
                                                        .value("request_reject")
                                                });
                                            }
                                            crate::main_config::PageDelivery::DedicatedServer => {
                                                f.action("request_reject.rs");
                                            }
                                        };

                                        f.input(|i| {
                                            i.type_("hidden").id("serial").name("serial").value(serials)
                                        });

                                        f.division(|form_group| {
                                            form_group.class("form-group");
                                            form_group.label(|label| {
                                                label.for_("rejection").text("Rejection Reason")
                                            });
                                            form_group.input(|i| {
                                                i.type_("text")
                                                    .id("rejection")
                                                    .name("rejection")
                                                    .placeholder("Provide a reason for rejection")
                                                    .required("")
                                            });
                                            form_group
                                        });

                                        f.input(|i| {
                                            i.type_("submit")
                                                .value("❌ Reject This Request")
                                                .class("btn btn-danger")
                                        });

                                        f
                                    });

                                    reject_container
                                });
                            }
                        }
                    }
                }

                content
            });

            d
        });
        b
    });
    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// A page for listing all https requests in the system. It also can enumerate a single request.
pub async fn ca_list_https_requests(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_list_https_requests(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_list_https_requests(ca, &s).await,
    }
}

/// Get the pending signing requests for a certificate authority
async fn handle_ca_list_ssh_requests(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let pki = ca.config.get_pki_name();
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    let csrr = if let Some(serialhex) = s.get.get("serial") {
        let serial: Result<Vec<u8>, std::num::ParseIntError> =
            crate::utility::decode_hex(serialhex.as_str());
        if let Ok(serial) = serial {
            ca.get_ssh_request_by_serial(serial).await
        } else {
            None
        }
    } else {
        None
    };

    // Same as the https list: enumerating every request is operator work and must not be
    // triggered by an unauthenticated request.
    let mut csr_list: Vec<(SshRequest, i64)> = Vec::new();
    if admin {
        ca.ssh_processing(|_index, csr, id| {
            csr_list.push((csr, id));
        })
        .await;
    }

    let mut html = html::root::Html::builder();
    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
        .body(|b| {
            // This is the operator's request queue. The https equivalent already required an
            // operator here; without it anyone who knew a serial could read another
            // customer's name, email, phone and principals. Customers follow up on their own
            // request through view_cert.rs instead.
            if admin && s.get.contains_key("serial") {
                if let Some(csrr) = csrr {
                    let serials = crate::utility::encode_hex(&csrr.sn);
                    b.anchor(|ab| {
                        ab.text("Back to all requests");
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                ab.href("?action=list_pending_requests")
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                ab.href(format!("{}{}ca/list.rs", s.proxy, pki))
                            }
                        };
                        ab
                    })
                    .line_break(|a| a);
                    b.text(format!("Name: {}", crate::utility::escape_html(&csrr.name)))
                        .line_break(|a| a);
                    b.text(format!(
                        "Email: {}",
                        crate::utility::escape_html(&csrr.email)
                    ))
                    .line_break(|a| a);
                    b.text(format!(
                        "Phone: {}",
                        crate::utility::escape_html(&csrr.phone)
                    ))
                    .line_break(|a| a);
                    if let Ok(u) = csrr.usage.try_into() {
                        let u: ssh_key::certificate::CertType = u;
                        b.text(format!("Certificate Usage: {:?}", u))
                            .line_break(|a| a);
                    } else {
                        b.text("Certificate Usage is invalid!").line_break(|a| a);
                    }
                    for p in &csrr.principals {
                        b.text(format!("Principal: {}", crate::utility::escape_html(p)))
                            .line_break(|a| a);
                    }
                    b.text(format!(
                        "Comment: {}",
                        crate::utility::escape_html(&csrr.comment)
                    ))
                    .line_break(|a| a);
                    match s.delivery {
                        crate::main_config::PageDelivery::Cgi => {
                            b.anchor(|ab| {
                                ab.text("Sign this request");
                                ab.href(format!("?action=request_sign&serial={serials}"));
                                ab
                            })
                            .line_break(|a| a);
                        }
                        crate::main_config::PageDelivery::DedicatedServer => {
                            b.anchor(|ab| {
                                ab.text("Sign this request");
                                ab.href(format!(
                                    "{}{}ca/request_sign.rs?serial={}",
                                    s.proxy, pki, serials
                                ));
                                ab
                            })
                            .line_break(|a| a);
                        }
                    }
                    b.form(|f| {
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                f.action("?action=request_reject")
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                f.action("request_reject.rs")
                            }
                        };
                        f.text("Reject reason")
                            .line_break(|a| a)
                            .input(|i| {
                                i.type_("hidden")
                                    .id("serial")
                                    .name("serial")
                                    .value(serials.clone())
                            })
                            .input(|i| i.type_("text").id("rejection").name("rejection"))
                            .line_break(|a| a);
                        f.input(|i| i.type_("submit").value("Reject this request"))
                            .line_break(|a| a);
                        f
                    });
                }
            } else if admin {
                b.text("List all pending requests");
                b.line_break(|a| a);
                for (index_shown, (csrr, _id)) in csr_list.into_iter().enumerate() {
                    if index_shown > 0 {
                        b.thematic_break(|a| a);
                    }
                    let serials = crate::utility::encode_hex(&csrr.sn);
                    b.anchor(|ab| {
                        ab.text("View this request");
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                ab.href(format!(
                                    "?action=list_pending_requests&serial={}",
                                    serials
                                ));
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                ab.href(format!("list.rs?serial={}", serials));
                            }
                        };
                        ab
                    })
                    .line_break(|a| a);
                    b.text(format!("Name: {}", crate::utility::escape_html(&csrr.name)))
                        .line_break(|a| a);
                    b.text(format!(
                        "Email: {}",
                        crate::utility::escape_html(&csrr.email)
                    ))
                    .line_break(|a| a);
                    b.text(format!(
                        "Phone: {}",
                        crate::utility::escape_html(&csrr.phone)
                    ))
                    .line_break(|a| a);
                }
                b.anchor(|ab| {
                    ab.text("Back to main page");
                    ab.href("?");
                    ab
                });
            }
            b
        });
    let html = html.build();

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// A page for listing all https requests in the system. It also can enumerate a single request.
async fn ca_list_ssh_requests(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_list_ssh_requests(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_list_ssh_requests(ca, &s).await,
    }
}

/// View all certificates for a certificate authority
async fn handle_ca_view_all_certs(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    const RESULTS_PER_PAGE: i64 = 10;

    let page = if let Some(p) = s.get.get("page") {
        if let Ok(p) = p.parse::<i64>() {
            p
        } else {
            0
        }
    } else {
        0
    };
    let offset = page * RESULTS_PER_PAGE;

    let mut csr_list: Vec<CertificateInfo> = Vec::new();
    let mut cert_count = 0;
    if admin {
        cert_count = ca
            .certificate_processing(RESULTS_PER_PAGE, offset, |ci| {
                csr_list.push(ci);
            })
            .await;
    }

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();

    let mut html = html::root::Html::builder();
    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
        .body(|b| {
            if admin {
                b.heading_1(|h| h.text("Current Certificates"))
                    .line_break(|a| a);
                b.text(format!("There are {} certificates total", cert_count))
                    .line_break(|a| a);
                for c in csr_list {
                    b.thematic_break(|a| a);
                    b.text(format!("Issued by: {}", c.cert.tbs_certificate.issuer))
                        .line_break(|a| a);
                    b.text(format!(
                        "Serial #: {}",
                        c.cert.tbs_certificate.serial_number
                    ))
                    .line_break(|a| a);
                    b.text(format!("Subject: {}", c.cert.tbs_certificate.subject))
                        .line_break(|a| a);
                    let serial = crate::utility::encode_hex(&c.serial);
                    match s.delivery {
                        crate::main_config::PageDelivery::Cgi => {
                            b.anchor(|ab| {
                                ab.text("View details");
                                ab.href(format!("?action=view_cert&serial={}", serial));
                                ab
                            });
                        }
                        crate::main_config::PageDelivery::DedicatedServer => {
                            b.anchor(|ab| {
                                ab.text("View details");
                                ab.href(format!("view_cert.rs?serial={}", serial));
                                ab
                            });
                        }
                    }
                    b.line_break(|lb| lb);
                    do_show_revoked(b, c.revoked);
                    b.text(format!(
                        "{:?}",
                        ca_common::CertificateSearchable::try_from(&c.cert)
                    ))
                    .line_break(|a| a);
                }
            }
            b.thematic_break(|a| a);
            if page > 0 {
                match s.delivery {
                    crate::main_config::PageDelivery::Cgi => {
                        b.anchor(|ab| {
                            ab.text("Prev page");
                            ab.href(format!("?action=view_all_certs&page={}", page - 1));
                            ab
                        })
                        .line_break(|a| a);
                    }
                    crate::main_config::PageDelivery::DedicatedServer => {
                        b.anchor(|ab| {
                            ab.text("Prev page");
                            ab.href(format!("./view_all_certs.rs?page={}", page - 1));
                            ab
                        })
                        .line_break(|a| a);
                    }
                }
            }
            if ((page + 1) * RESULTS_PER_PAGE) < cert_count {
                match s.delivery {
                    crate::main_config::PageDelivery::Cgi => {
                        b.anchor(|ab| {
                            ab.text("Next page");
                            ab.href(format!("?action=view_all_certs&page={}", page + 1));
                            ab
                        })
                        .line_break(|a| a);
                    }
                    crate::main_config::PageDelivery::DedicatedServer => {
                        b.anchor(|ab| {
                            ab.text("Next page");
                            ab.href(format!("./view_all_certs.rs?page={}", page + 1));
                            ab
                        })
                        .line_break(|a| a);
                    }
                }
            }
            b.line_break(|lb| lb);
            b.anchor(|ab| {
                ab.text("Back to main page");
                ab.href("?");
                ab
            });
            b.line_break(|lb| lb);
            b
        });
    let html = html.build();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));

    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// A page for viewing all certificates in the certificate authority
pub async fn ca_view_all_certs(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_view_all_certs(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_view_all_certs(ca, &s).await,
    }
}

/// View a user certificate for a certificate authority
async fn handle_ca_view_user_https_cert(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let pki = ca.config.get_pki_name();
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();

    let mut cert: Option<RawCertificateInfo> = None;
    let mut csr = None;
    let mut rejection = None;
    let mut myserial = String::new();

    if let Some(serialhex) = s.get.get("serial") {
        let serial: Result<Vec<u8>, std::num::ParseIntError> =
            crate::utility::decode_hex(serialhex.as_str());
        if let Ok(serial) = serial {
            cert = ca.get_user_cert(serial.clone()).await;
            if cert.is_none() {
                csr = ca.get_csr_by_serial(serial.clone()).await;
            }
            rejection = ca.get_rejection_reason_by_serial(serial.clone()).await;
            myserial = crate::utility::encode_hex(&serial);
        }
    }

    let mut html = html::root::Html::builder();
    html.head(|h| {
        generic_head(h, s, ca)
            .title(|t| t.text(ca.config.common_name.to_owned()))
            .script(|sb| {
                sb.src(s.get_absolute_url(pki, "js/certgen.js"));
                sb
            })
    })
    .body(|b| {
        b.script(|s| {
            s.text("async function run() {\n")
                .text("await wasm_bindgen();\n")
                .text("}\n")
                .text("run();\n")
        });
        if let Some(ci) = cert {
            let cert_der = ci.cert;
            use der::Decode;
            let cert: Result<x509_cert::certificate::CertificateInner, der::Error> =
                x509_cert::Certificate::from_der(&cert_der);
            match cert {
                Ok(cert) => {
                    if let Some(r) = ci.revoked {
                        b.text("CERTIFICATE IS REVOKED").line_break(|a| a);
                        do_show_revoked(b, r.data.revocation_reason);
                        b.text(format!("Revoked at {}", r.revoked.to_rfc2822()))
                            .line_break(|a| a);
                    }
                    let csr_names: Vec<String> = cert
                        .tbs_certificate
                        .subject
                        .0
                        .iter()
                        .map(|n| format!("{}", n))
                        .collect();
                    let t = csr_names.join(", ");
                    b.text(t).line_break(|a| a);
                    if admin {
                        if let Ok(duration) = cert
                            .tbs_certificate
                            .validity
                            .not_after
                            .to_system_time()
                            .duration_since(
                                cert.tbs_certificate.validity.not_before.to_system_time(),
                            )
                        {
                            b.text(format!(
                                "Valid for {} days from {} to {}",
                                duration.as_secs() / 86400,
                                cert.tbs_certificate.validity.not_before,
                                cert.tbs_certificate.validity.not_after
                            ))
                            .line_break(|a| a);
                        } else {
                            b.text(format!(
                                "Valid for ??? days from {} to {}",
                                cert.tbs_certificate.validity.not_before,
                                cert.tbs_certificate.validity.not_after
                            ))
                            .line_break(|a| a);
                        }
                    }
                    if let Some(extensions) = &cert.tbs_certificate.extensions {
                        for e in extensions {
                            let ca = CertAttribute::with_oid_and_data(
                                e.extn_id.into(),
                                e.extn_value.to_owned(),
                            );
                            if let Ok(ca) = ca {
                                match ca {
                                    CertAttribute::ExtendedKeyUsage(ek) => {
                                        for key_use in ek {
                                            b.text(format!("\tUsage: {:?}", key_use))
                                                .line_break(|a| a);
                                        }
                                    }
                                    CertAttribute::Unrecognized(oid, a) => {
                                        b.text(format!("\tUnrecognized: {:?} {:02X?}", oid, a))
                                            .line_break(|a| a);
                                    }
                                    CertAttribute::SubjectAlternativeName(names) => {
                                        b.text(format!("Alternate names: {}", names.join(",")))
                                            .line_break(|a| a);
                                    }
                                    CertAttribute::SubjectKeyIdentifier(i) => {
                                        let p: Vec<String> =
                                            i.iter().map(|a| format!("{:02X}", a)).collect();
                                        b.text(format!("Subject key identifer: {}", p.join(":")))
                                            .line_break(|a| a);
                                    }
                                    CertAttribute::BasicContraints { ca, path_len } => {
                                        b.text(format!(
                                            "Basic Contraints: CA:{}, Path length {}",
                                            ca, path_len
                                        ))
                                        .line_break(|a| a);
                                    }
                                    CertAttribute::AuthorityInfoAccess(aias) => {
                                        for aia in aias {
                                            b.text(format!(
                                                "Authority Information Access: {:?}",
                                                aia
                                            ))
                                            .line_break(|a| a);
                                        }
                                    }
                                }
                            }
                        }
                    }
                    b.form(|f| {
                        f.method("post");
                        f.text("Reason to revoke").line_break(|a| a);
                        f.select(|s| {
                            s.option(|o| o.value("0").text("Unspecified"));
                            s.option(|o| o.value("1").text("Key compromise"));
                            s.option(|o| o.value("2").text("Ca Compromise"));
                            s.option(|o| o.value("3").text("Affiliation changed"));
                            s.option(|o| o.value("4").text("Superseded"));
                            s.option(|o| o.value("5").text("Cessation of operation"));
                            s.option(|o| o.value("6").text("Certificate hold"));
                            s.option(|o| o.value("8").text("Remove from crl"));
                            s.option(|o| o.value("9").text("Privilege withdrawn"));
                            s.option(|o| o.value("10").text("AA Compromise"));
                            s.id("reason").name("reason");
                            s
                        });
                        let myserial2 = myserial.clone();
                        f.input(|i| i.type_("hidden").id("id").name("serial").value(myserial2));
                        f.input(|i| i.type_("submit").value("REVOKE"))
                            .line_break(|a| a);
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                f.action("?action=revoke_cert")
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                f.action("revoke_cert.rs")
                            }
                        };
                        f
                    })
                    .line_break(|a| a);
                    b.button(|b| {
                        b.text("Build certificate")
                            .onclick("wasm_bindgen.build_cert()")
                    });
                    b.form(|form| {
                        form.input(|i| i.type_("file").id("file-selector"))
                            .line_break(|a| a);
                        form.text("Password for private key").line_break(|a| a);
                        form.input(|i| i.type_("password").id("password"));
                        form.line_break(|a| a);
                        form.text("Password for certificate").line_break(|a| a);
                        form.input(|i| i.type_("password").id("cert-password"));
                        form.line_break(|a| a);
                        form
                    });
                    let myserial2 = myserial.clone();
                    b.division(|div| {
                        div.class("hidden");
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => div.anchor(|a| {
                                a.id("get_request")
                                    .text(format!("?action=get_cert&serial={}&type=pem", myserial2))
                            }),
                            crate::main_config::PageDelivery::DedicatedServer => div.anchor(|a| {
                                a.id("get_request")
                                    .text(format!("get_cert.rs?serial={}&type=pem", myserial2))
                            }),
                        };
                        div
                    });
                    b.line_break(|lb| lb);
                }
                Err(e) => {
                    service::log::error!("Error reading certificate {:?}", e);
                }
            }
        } else if let Some(reason) = rejection {
            if reason.is_empty() {
                b.text("Your request is rejected: No reason given")
                    .line_break(|a| a);
            } else {
                // The reason is text an operator typed into a form and it is rendered back
                // to the customer who submitted the request, so it is attacker-influenced
                // content on a customer page.
                b.text(format!(
                    "Your request is rejected: {}",
                    crate::utility::escape_html(&reason)
                ))
                .line_break(|a| a);
            }
            b.text(format!("{}", time::OffsetDateTime::now_utc()))
                .line_break(|a| a);
        } else if csr.is_some() {
            b.text(format!(
                "Your request is pending at {}",
                time::OffsetDateTime::now_utc()
            ))
            .line_break(|a| a);
        }
        b.anchor(|ab| {
            ab.text("Back to main page");
            ab.href("?");
            ab
        });
        b.line_break(|lb| lb);
        b
    });
    let html = html.build();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));

    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Runs the page for fetching the user certificate for the certificate authority being run
pub async fn ca_view_user_https_cert(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_view_user_https_cert(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_view_user_https_cert(ca, &s).await,
    }
}

/// View a user certificate for a certificate authority
async fn handle_ca_view_user_ssh_cert(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let pki = ca.config.get_pki_name();
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    let response = hyper::Response::new("dummy");
    let (response, _dummybody) = response.into_parts();

    let mut cert: Option<RawCertificateInfo> = None;
    let mut csr = None;
    let mut rejection = None;
    let mut myserial = Vec::new();

    if let Some(serialhex) = s.get.get("serial") {
        let serial: Result<Vec<u8>, std::num::ParseIntError> =
            crate::utility::decode_hex(serialhex.as_str());
        if let Ok(serial) = serial {
            cert = ca.get_user_cert(serial.clone()).await;
            if cert.is_none() {
                csr = ca.get_ssh_request_by_serial(serial.clone()).await;
            }
            // A rejected request keeps its row, so the rejection has to be looked up even
            // when the request is still present.
            rejection = Some(ca.get_rejection_reason_by_serial(serial.clone()).await);
            myserial = serial;
        }
    }

    let mut html = html::root::Html::builder();
    html.head(|h| {
        generic_head(h, s, ca)
            .title(|t| t.text(ca.config.common_name.to_owned()))
            .script(|sb| {
                sb.src(s.get_absolute_url(pki, "js/certgen.js"));
                sb
            })
    })
    .body(|b| {
        b.script(|s| {
            s.text("async function run() {\n")
                .text("await wasm_bindgen();\n")
                .text("}\n")
                .text("run();\n")
        });
        if cert.is_some() {
            if admin {
                b.text(format!("Valid from {} to {}", 42, 43))
                    .line_break(|a| a);
            }
            b.button(|b| {
                b.text("Build certificate")
                    .onclick("wasm_bindgen.build_cert()")
            });
            b.form(|form| {
                form.input(|i| i.type_("file").id("file-selector"))
                    .line_break(|a| a);
                form.text("Password for private key").line_break(|a| a);
                form.input(|i| i.type_("password").id("password"));
                form.line_break(|a| a);
                form.text("Password for certificate").line_break(|a| a);
                form.input(|i| i.type_("password").id("cert-password"));
                form.line_break(|a| a);
                form
            });
            let serials = crate::utility::encode_hex(&myserial);
            b.division(|div| {
                div.class("hidden");
                div.anchor(|a| {
                    a.id("get_request").text(format!(
                        "{}{}ca/get_cert.rs?serial={}&type=pem",
                        s.proxy, pki, serials
                    ))
                });
                div
            });
            b.line_break(|lb| lb);
        } else if let Some(Some(reason)) = rejection {
            if reason.is_empty() {
                b.text("Your request is rejected: No reason given")
                    .line_break(|a| a);
            } else {
                // Same sink as the https view above: operator supplied text rendered back to
                // the customer, so it cannot be interpolated raw.
                b.text(format!(
                    "Your request is rejected: {}",
                    crate::utility::escape_html(&reason)
                ))
                .line_break(|a| a);
            }
            b.text(format!("{}", time::OffsetDateTime::now_utc()))
                .line_break(|a| a);
        } else if csr.is_some() {
            b.text(format!(
                "Your request is pending at {}",
                time::OffsetDateTime::now_utc()
            ))
            .line_break(|a| a);
        }
        b.anchor(|ab| {
            ab.text("Back to main page");
            ab.href("?");
            ab
        });
        b.line_break(|lb| lb);
        b
    });
    let html = html.build();
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.to_string()));

    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Runs the page for fetching the user certificate for the certificate authority being run
async fn ca_view_user_ssh_cert(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_view_user_ssh_cert(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_view_user_ssh_cert(ca, &s).await,
    }
}

/// Get a user certificate for a certificate authority
async fn handle_ca_get_user_cert(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    let mut cert: Option<Vec<u8>> = None;

    if let Some(serialhex) = s.get.get("serial") {
        let serial: Result<Vec<u8>, std::num::ParseIntError> =
            crate::utility::decode_hex(serialhex.as_str());
        if let Ok(serial) = serial {
            if let Some(rci) = ca.get_user_cert(serial.clone()).await {
                let cert_der = rci.cert;
                let ty = if s.get.contains_key("type") {
                    s.get.get("type").unwrap().to_owned()
                } else {
                    "der".to_string()
                };
                let serials = crate::utility::encode_hex(&serial);
                match ty.as_str() {
                    "der" => {
                        response.headers.append(
                            "Content-Type",
                            HeaderValue::from_static("application/x509-ca-cert"),
                        );
                        let name = format!("attachment; filename={}.der", serials);
                        response
                            .headers
                            .append("Content-Disposition", HeaderValue::from_str(&name).unwrap());
                        cert = Some(cert_der);
                    }
                    "pem" => {
                        use der::Decode;
                        response.headers.append(
                            "Content-Type",
                            HeaderValue::from_static("application/x-pem-file"),
                        );
                        let name = format!("attachment; filename={}.pem", serials);
                        if let Ok(name) = HeaderValue::from_str(&name) {
                            response.headers.append("Content-Disposition", name);
                        }
                        match der::Document::from_der(&cert_der)
                            .and_then(|d| d.to_pem("CERTIFICATE", pkcs8::LineEnding::CRLF))
                        {
                            Ok(pem) => cert = Some(pem.as_bytes().to_vec()),
                            Err(e) => {
                                // Stored data that will not parse is a data problem, not a
                                // reason to take the connection down.
                                service::log::error!("Stored certificate would not encode: {e}");
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Some(_sc) = s.get.get("smartcard") {
        let mut bm = Vec::new();
        if let Some(cert) = cert {
            // The card tooling parses a url encoded form, which cannot carry the binary der
            // the default `type` produces, and unwrapping the conversion here let any client
            // that asked for `smartcard` without `type=pem` panic the handler. Fall back to
            // encoding the der as pem rather than answering with bytes that cannot be
            // represented.
            let text = match String::from_utf8(cert.clone()) {
                Ok(s) => Some(s),
                Err(_) => {
                    use der::Decode;
                    der::Document::from_der(&cert)
                        .and_then(|d| d.to_pem("CERTIFICATE", pkcs8::LineEnding::CRLF))
                        .map(|p| p.as_str().to_string())
                        .ok()
                }
            };
            if let Some(text) = text {
                bm.push(("cert", text));
            }
        }
        let bm2: Vec<(&str, &str)> = bm
            .as_slice()
            .iter()
            .map(|(i, a)| (*i, a.as_str()))
            .collect();
        let bm = url_encoded_data::stringify(bm2.as_slice());

        let response = hyper::Response::new("dummy");
        let (response, _dummybody) = response.into_parts();
        let body = http_body_util::Full::new(hyper::body::Bytes::from(bm));
        WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        }
    } else {
        let body = if let Some(cert) = cert {
            http_body_util::Full::new(hyper::body::Bytes::copy_from_slice(&cert))
        } else {
            http_body_util::Full::new(hyper::body::Bytes::from("missing"))
        };
        WebResponse {
            response: hyper::http::Response::from_parts(response, body),
            cookie: s.logincookie.clone(),
        }
    }
}

/// Runs the page for fetching the user certificate for the certificate authority being run
pub async fn ca_get_user_cert(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_get_user_cert(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_get_user_cert(ca, &s).await,
    }
}

/// Get the admin certificate for a certificate authority
async fn handle_ca_get_admin(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    let mut cert: Option<Vec<u8>> = None;

    let p = s.post.form();
    if let Some(p) = p {
        if let Some(token) = p.get_first("token") {
            // This comparison guards the download of the admin pkcs#12, which for a soft
            // authority contains the admin private key. A plain `==` gives up the position
            // of the first differing byte through timing, and there is no other gate on
            // this endpoint, so the comparison has to be the constant time one.
            if crate::utility::constant_time_eq(ca.admin_access.as_str(), token) {
                if let Ok(c) = ca.get_admin_cert().await {
                    match &ca.config.admin_cert {
                        CertificateType::Soft(p) => {
                            cert = c.try_p12(p);
                            if cert.is_some() {
                                response.headers.append(
                                    "Content-Type",
                                    HeaderValue::from_static("application/x-pkcs12"),
                                );
                                response.headers.append(
                                    "Content-Disposition",
                                    HeaderValue::from_static("attachment; filename=admin.p12"),
                                );
                            }
                        }
                        CertificateType::External => {
                            cert = c.contents().ok();
                            if cert.is_some() {
                                response.headers.append(
                                    "Content-Type",
                                    HeaderValue::from_static("application/x-x509-user-cert"),
                                );
                                response.headers.append(
                                    "Content-Disposition",
                                    HeaderValue::from_static("attachment; filename=admin.der"),
                                );
                            }
                        }
                    }
                }
                // This endpoint hands out the admin certificate, which for a soft
                // authority includes its private key. Both halves of the outcome
                // belong in the audit trail.
                ca.audit_record(
                    s,
                    "admin access token",
                    "admin download",
                    None,
                    if cert.is_some() { "ok" } else { "failed" },
                )
                .await;
            } else {
                ca.audit_record(
                    s,
                    "admin access token",
                    "admin download",
                    None,
                    "refused: bad token",
                )
                .await;
            }
        }
    }

    let body = if let Some(cert) = cert {
        http_body_util::Full::new(hyper::body::Bytes::copy_from_slice(&cert))
    } else {
        let mut html = html::root::Html::builder();
        html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
            .body(|b| {
                b.anchor(|ab| {
                    ab.text("Back to main page");
                    ab.href("?");
                    ab
                })
                .line_break(|a| a);
                b.form(|f| {
                    f.method("POST");
                    f.text("Access key for admin certificate")
                        .line_break(|a| a)
                        .input(|i| i.type_("password").name("token").id("token"))
                        .line_break(|a| a);
                    f.input(|i| i.type_("submit")).line_break(|a| a);
                    f
                });
                b
            });
        http_body_util::Full::new(hyper::body::Bytes::from(html.build().to_string()))
    };
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Runs the page for fetching the ca certificate for the certificate authority being run
pub async fn ca_get_admin(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_get_admin(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_get_admin(ca, &s).await,
    }
}

/// Get a ca cert for a certificate authrity
async fn handle_ca_get_cert(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    let mut cert: Option<Vec<u8>> = None;

    if let Ok(cert_der) = ca.root_ca_cert() {
        match &ca.config.sign_method {
            CertificateSigningMethod::Https(_m) => {
                let ty = if s.get.contains_key("type") {
                    s.get.get("type").unwrap().to_owned()
                } else {
                    "der".to_string()
                };

                match ty.as_str() {
                    "der" => {
                        response.headers.append(
                            "Content-Type",
                            HeaderValue::from_static("application/x509-ca-cert"),
                        );
                        response.headers.append(
                            "Content-Disposition",
                            HeaderValue::from_static("attachment; filename=ca.der"),
                        );
                        cert = cert_der.contents().ok();
                    }
                    "pem" => {
                        response.headers.append(
                            "Content-Type",
                            HeaderValue::from_static("application/x-pem-file"),
                        );
                        response.headers.append(
                            "Content-Disposition",
                            HeaderValue::from_static("attachment; filename=ca.pem"),
                        );
                        if let Some(pem) = cert_der.public_pem() {
                            cert = Some(pem.as_bytes().to_vec());
                        }
                    }
                    _ => {}
                }
            }
            CertificateSigningMethod::Ssh(_m) => {
                response
                    .headers
                    .append("Content-Type", HeaderValue::from_static("text/plain"));
                response.headers.append(
                    "Content-Disposition",
                    HeaderValue::from_static("attachment; filename=ca.txt"),
                );
                if let Some(pem) = cert_der.public_pem() {
                    cert = Some(pem.as_bytes().to_vec());
                }
            }
        }
    }

    let body = if let Some(cert) = cert {
        http_body_util::Full::new(hyper::body::Bytes::copy_from_slice(&cert))
    } else {
        http_body_util::Full::new(hyper::body::Bytes::from("missing"))
    };
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Runs the page for fetching the ca certificate for the certificate authority being run
pub async fn ca_get_cert(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_get_cert(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_get_cert(ca, &s).await,
    }
}

/// Ocsp requirements
struct OcspRequirements {
    /// Is a signure required for ocsp requests?
    signature: bool,
}

impl OcspRequirements {
    /// Construct a new Self
    fn new() -> Self {
        Self { signature: false }
    }
}

/// A helper function for building an ocsp response
async fn build_ocsp_response(
    ca: &mut Ca,
    req: ocsp::request::OcspRequest,
) -> Result<ocsp::response::OcspResponse, ocsp::response::OcspRespStatus> {
    let mut nonce = None;
    let mut crl = None;

    let mut responses = Vec::new();
    let mut extensions = Vec::new();

    let ocsp_cert = ca
        .ocsp_ca_cert()
        .map_err(|_| ocsp::response::OcspRespStatus::InternalError)?;
    let root_cert = ca
        .root_ca_cert()
        .map_err(|_| ocsp::response::OcspRespStatus::InternalError)?;

    let root_x509_cert = root_cert
        .x509_cert()
        .map_err(|_| ocsp::response::OcspRespStatus::InternalError)?;
    let ocsp_x509_cert = ocsp_cert
        .x509_cert()
        .map_err(|_| ocsp::response::OcspRespStatus::InternalError)?;

    for r in req.tbs_request.request_list {
        service::log::info!("Looking up a certificate");
        let stat = ca.get_cert_status(&root_x509_cert, &r.certid).await;
        match stat {
            Ok(stat) => {
                let resp = ocsp::response::OneResp {
                    cid: r.certid,
                    cert_status: stat,
                    this_update: ocsp::common::asn1::GeneralizedTime::now(),
                    next_update: None,
                    one_resp_ext: None,
                };
                responses.push(resp);
            }
            Err(e) => {
                match e {
                    // The certid asked for something that cannot be computed here, such as a
                    // hash algorithm that is not supported
                    crate::ca::OcspStatusError::Malformed => {
                        service::log::error!("Unable to determine the status of a certificate");
                        return Err(ocsp::response::OcspRespStatus::MalformedReq);
                    }
                    // The revocation store did not answer. Answering "good" here would let a
                    // revoked certificate pass, so the response has to be an error.
                    crate::ca::OcspStatusError::Internal => {
                        service::log::error!("Revocation lookup failed, unable to answer");
                        return Err(ocsp::response::OcspRespStatus::InternalError);
                    }
                }
            }
        }
    }
    if let Some(extensions) = req.tbs_request.request_ext {
        for e in extensions {
            match e.ext {
                ocsp::common::ocsp::OcspExt::Nonce { nonce: n } => nonce = Some(n),
                ocsp::common::ocsp::OcspExt::CrlRef { url, num, time } => {
                    crl = Some((url, num, time));
                }
                // RFC 6960 4.1.2, an extension that the responder does not act on is
                // ignored. This responder only produces basic responses signed with the
                // certificate authority key, so none of the remaining extensions change
                // the response
                other => {
                    service::log::info!("Ignoring ocsp request extension {other:?}");
                }
            }
        }
    }

    let hash = HashType::Sha1
        .hash(
            ocsp_x509_cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes(),
        )
        .ok_or(ocsp::response::OcspRespStatus::InternalError)?;
    let id = ocsp::response::ResponderId::new_key_hash(&hash);

    if let Some(ndata) = nonce {
        let n = ndata;
        let data = ocsp::common::ocsp::OcspExt::Nonce { nonce: n }
            .to_der()
            .unwrap();
        let datas = yasna::construct_der(|w| {
            w.write_sequence(|w| {
                w.next().write_der(&data);
            });
        });
        let mut exts = ocsp::common::ocsp::OcspExtI::parse(&datas)
            .map_err(|_| ocsp::response::OcspRespStatus::MalformedReq)?;
        extensions.append(&mut exts);
    }

    if crl.is_some() {
        // RFC 6960 4.1.2.1, the crl reference is a request for the responder to use a
        // particular crl. This responder answers from its own revocation store, so the
        // reference is noted and otherwise ignored. It must never be fatal: this handler is
        // reachable without credentials, and panicking on a request extension lets anyone
        // drop connections to the responder.
        service::log::info!("Ignoring ocsp crl reference");
    }

    let extensions = if extensions.is_empty() {
        None
    } else {
        Some(extensions)
    };

    let data = ocsp::response::ResponseData::new(
        id,
        ocsp::common::asn1::GeneralizedTime::now(),
        responses,
        extensions,
    );

    let data_der = data
        .to_der()
        .map_err(|_| ocsp::response::OcspRespStatus::InternalError)?;

    let signature = ocsp_cert
        .sign(&data_der)
        .await
        .ok_or(ocsp::response::OcspRespStatus::InternalError)?;
    let mut certs = Vec::new();
    certs.push(
        ocsp_cert
            .contents()
            .map_err(|_| ocsp::response::OcspRespStatus::InternalError)?,
    );
    certs.push(
        root_cert
            .contents()
            .map_err(|_| ocsp::response::OcspRespStatus::InternalError)?,
    );
    let certs = Some(certs);

    let bresp = ocsp::response::BasicResponse::new(
        data,
        signature.oid().unwrap().to_ocsp(),
        signature.signature(),
        certs,
    );
    let bytes =
        ocsp::response::ResponseBytes::new_basic(OID_OCSP_RESPONSE_BASIC.to_ocsp(), bresp).unwrap();
    Ok(ocsp::response::OcspResponse::new_success(bytes))
}

/// Run an ocsp response for a ca
async fn handle_ca_ocsp_responder(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let ocsp_request = s.post.ocsp();

    let mut ocsp_requirements = OcspRequirements::new();
    let ocsp_response = if let Some(ocsp) = ocsp_request {
        let config = &ca.config;
        ocsp_requirements.signature = config.ocsp_signature;

        if ocsp_requirements.signature {
            match ocsp.optional_signature {
                None => Ok(ocsp::response::OcspResponse::new_non_success(
                    ocsp::response::OcspRespStatus::SigRequired,
                )
                .unwrap()),
                Some(s) => {
                    service::log::info!("Signature is {:?}", s);
                    // The signature on the request has not been verified, and this
                    // responder will not answer as though it had. RFC 6960 offers
                    // `sigRequired` and `malformedRequest` for exactly this case; answering
                    // is preferable to the whole endpoint failing.
                    //
                    // TODO: verify `s` against a certificate this authority trusts for ocsp
                    // request signing, then fall through to `build_ocsp_response`.
                    service::log::error!(
                        "ocsp request signature verification is not implemented, refusing the \
                         request"
                    );
                    Err(ocsp::response::OcspRespStatus::SigRequired)
                }
            }
        } else {
            build_ocsp_response(ca, ocsp).await
        }
    } else {
        service::log::error!("Did not parse ocsp request");
        Ok(ocsp::response::OcspResponse::new_non_success(
            ocsp::response::OcspRespStatus::MalformedReq,
        )
        .unwrap())
    };

    let der = match ocsp_response {
        Ok(ocsp_response) => {
            let der = ocsp_response.to_der().unwrap();
            der
        }
        Err(s) => {
            let resp = ocsp::response::OcspResponse::new_non_success(s).unwrap();
            resp.to_der().unwrap()
        }
    };

    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    response.headers.append(
        "Content-Type",
        HeaderValue::from_static("application/ocsp-response"),
    );

    let body = http_body_util::Full::new(hyper::body::Bytes::from(der));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Run the ocsp responder
async fn ca_ocsp_responder(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_ocsp_responder(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_ocsp_responder(ca, &s).await,
    }
}

async fn handle_ca_api(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let call = s.get.get("call").map(|a| a.to_owned()).or(s
        .post
        .form()
        .and_then(|f| f.get_first("call").map(|a| a.to_string())));
    let contents: String = match call.as_deref() {
        Some("applet") => {
            let appletid: Option<i64> = s.get.get("id").and_then(|a| a.parse().ok());
            if let Some(appletid) = appletid {
                if let Some(applet) = ca.medium.retrieve_applet(appletid).await {
                    let call2 = s.get.get("call2").map(|a| a.as_str());
                    match call2 {
                        Some(call2) => {
                            if let Some(userid) = ca.get_current_user(&s.user_certs).await {
                                applet.api_call(call2, appletid, userid, ca, s).await
                            } else {
                                String::new()
                            }
                        }
                        None => toml::to_string(&applet.api_calls()).unwrap(),
                    }
                } else {
                    String::new()
                }
            } else {
                String::new()
            }
        }
        _ => {
            let mut applets_list = Vec::new();
            if let Some(applets) = ca.medium.retrieve_all_applets().await {
                for applet in applets {
                    applets_list.push(applet.0 as i64);
                }
            }
            let v = cert_common::api::AppletList {
                applet_ids: applets_list,
            };
            toml::to_string(&v).unwrap()
        }
    };

    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    response.headers.append(
        "Content-Type",
        HeaderValue::from_static("application/ocsp-response"),
    );
    let body = http_body_util::Full::new(hyper::body::Bytes::from(contents));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Run the ocsp responder
pub async fn ca_api(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => handle_ca_api(ca, &s).await,
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_api(ca, &s).await,
    }
}

/// Run an ocsp response for a ca
async fn handle_ca_refresh_certificate_search(ca: &mut Ca, s: &WebPageContext) -> WebResponse {
    let mut admin = false;
    let cs = s.user_certs.all_certs();
    for cert in cs {
        if ca.is_admin(cert).await {
            admin = true;
        }
    }

    const RESULTS_PER_PAGE: i64 = 100;

    let page = if let Some(p) = s.get.get("page") {
        if let Ok(p) = p.parse::<i64>() {
            p
        } else {
            0
        }
    } else {
        0
    };
    let offset = page * RESULTS_PER_PAGE;

    let mut list: Vec<CertificateInfo> = Vec::new();
    if admin {
        ca.certificate_processing(RESULTS_PER_PAGE, offset, |ci| {
            list.push(ci);
        })
        .await;
    }

    let count_worked = list.len();
    for cert in list {
        let id = ca.get_id_from_serial(cert.serial).await.unwrap();
        ca.insert_searchable(&cert.cert, id).await;
    }

    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    let mut html = html::root::Html::builder();
    html.head(|h| generic_head(h, s, ca).title(|t| t.text(ca.config.common_name.to_owned())))
        .body(|b| {
            if admin {
                b.anchor(|ab| {
                    ab.text("Back to main page");
                    ab.href("?");
                    ab
                })
                .line_break(|a| a);
                b.text(format!(
                    "Updated {} certificate search elements",
                    count_worked
                ))
                .line_break(|a| a);
                if count_worked > 0 {
                    match s.delivery {
                        crate::main_config::PageDelivery::Cgi => {
                            b.anchor(|ab| {
                                ab.text("Process next page");
                                ab.href(format!(
                                    "?action=refresh_certificate_search&page={}",
                                    page + 1
                                ));
                                ab
                            })
                            .line_break(|a| a);
                        }
                        crate::main_config::PageDelivery::DedicatedServer => {
                            b.anchor(|ab| {
                                ab.text("Process next page");
                                ab.href(format!(
                                    "./refresh_certificate_search.rs?page={}",
                                    page + 1
                                ));
                                ab
                            })
                            .line_break(|a| a);
                        }
                    }
                }
            }
            b
        });
    let body = http_body_util::Full::new(hyper::body::Bytes::from(html.build().to_string()));
    WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie.clone(),
    }
}

/// Run the refresh process that rebuilds the search table
pub async fn ca_refresh_certificate_search(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = match pb.file_name().and_then(|n| n.to_str()) {
                Some(n) => n,
                None => return unknown_ca(&s),
            };
            match pki.all_ca.get_mut(name) {
                Some(LocalOrRemoteCa::Local(ca)) => {
                    handle_ca_refresh_certificate_search(ca, &s).await
                }
                Some(LocalOrRemoteCa::Remote) => remote_not_implemented(&s, name),
                None => unknown_ca(&s),
            }
        }
        PkiInstance::Ca(ca) => handle_ca_refresh_certificate_search(ca, &s).await,
    }
}

/// Add elements for a generic header in the ca code.
/// # Arguments
/// * h - The `html::metadata::builders::HeadBuilder` to modify
/// * s - The context for the webpage
/// * Returns - The modified `html::metadata::builders::HeadBuilder`
/// The url of the privacy statement page
///
/// The page is generated from the configuration, so it is a regular page of the service
/// rather than static content.
pub fn privacy_url(s: &WebPageContext, pki: &str) -> String {
    match s.delivery {
        crate::main_config::PageDelivery::Cgi => "?action=privacy".to_string(),
        crate::main_config::PageDelivery::DedicatedServer => {
            s.get_absolute_url(pki, "ca/privacy.rs")
        }
    }
}

/// Add the metadata shared by every generated page
///
/// `pki` is the value of [CaConfiguration::get_pki_name], empty for a page that belongs to
/// the pki itself rather than to one of the certificate authorities it hosts.
pub fn page_head<'a>(
    h: &'a mut html::metadata::builders::HeadBuilder,
    s: &WebPageContext,
    pki: &str,
) -> &'a mut html::metadata::builders::HeadBuilder {
    h.meta(|m| m.charset("UTF-8"));
    match s.delivery {
        crate::main_config::PageDelivery::Cgi => {
            h.link(|h| h.href("./css/ca.css").rel("stylesheet").media("all"));
            h.link(|h| {
                h.href("./css/ca-mobile.css")
                    .rel("stylesheet")
                    .media("screen and (max-width: 640px)")
            });
        }
        crate::main_config::PageDelivery::DedicatedServer => {
            h.link(|h| {
                h.href(s.get_absolute_url(pki, "css/ca.css"))
                    .rel("stylesheet")
                    .media("all")
            });
            h.link(|h| {
                h.href(s.get_absolute_url(pki, "css/ca-mobile.css"))
                    .rel("stylesheet")
                    .media("screen and (max-width: 640px)")
            });
        }
    }
    h
}

fn generic_head<'a>(
    h: &'a mut html::metadata::builders::HeadBuilder,
    s: &WebPageContext,
    ca: &Ca,
) -> &'a mut html::metadata::builders::HeadBuilder {
    let pki = ca.config.get_pki_name();
    page_head(h, s, pki)
}

/// Register static file remaps into the specified hashmap
pub fn ca_register_files(
    pki: &PkiInstance,
    static_map: &mut std::collections::HashMap<String, String>,
) {
    match pki {
        PkiInstance::Pki(pki) => {
            service::log::info!("Registering pki static files");
            for (name, ca) in pki.all_ca.iter() {
                if let LocalOrRemoteCa::Local(_) = ca {
                    static_map.insert(
                        format!("/pki/{}/css/ca.css", name),
                        "/css/ca.css".to_string(),
                    );
                    static_map.insert(
                        format!("/pki/{}/css/ca-mobile.css", name),
                        "/css/ca-mobile.css".to_string(),
                    );
                    static_map.insert(
                        format!("/pki/{}/js/certgen_bg.wasm", name),
                        "/js/certgen_bg.wasm".to_string(),
                    );
                    static_map.insert(
                        format!("/pki/{}/js/certgen_wasm.js", name),
                        "/js/certgen_wasm.js".to_string(),
                    );
                    static_map.insert(
                        format!("/pki/{}/js/certgen.js", name),
                        "/js/certgen.js".to_string(),
                    );
                }
            }
        }
        PkiInstance::Ca(_ca) => {
            service::log::info!("Registering ca static files");
        }
    }
}

/// Register a test handler that can terminate the server early
pub fn ca_register_test(pki: &PkiInstance, router: &mut WebRouter<WebPageContext>) {
    match pki {
        PkiInstance::Pki(pki) => {
            for (name, ca) in &pki.all_ca {
                if let LocalOrRemoteCa::Local(ca) = ca {
                    router.register(&format!("/pki/{}/test-exit.rs", name), ca_test_exit);
                }
            }
        }
        PkiInstance::Ca(ca) => {
            router.register("/test-exit.rs", ca_test_exit);
        }
    }
}

/// Register handlers into the specified webrouter.
pub fn ca_register(pki: &PkiInstance, router: &mut WebRouter<WebPageContext>) {
    let register = |router: &mut WebRouter<WebPageContext>, name: &str, ca: &Ca| {
        router.register(&format!("{}/ca", name), ca_main_page);
        router.register(&format!("{}/ca/", name), ca_main_page2);
        router.register(&format!("{}/ca/get_ca.rs", name), ca_get_cert);
        router.register(&format!("{}/ca/request.rs", name), ca_request);
        router.register(&format!("{}/ca/submit_request.rs", name), ca_submit_request);
        router.register(&format!("{}/ca/view_all_certs.rs", name), ca_view_all_certs);
        router.register(&format!("{}/ca/get_cert.rs", name), ca_get_user_cert);
        router.register(&format!("{}/ca/ocsp", name), ca_ocsp_responder);
        router.register(
            &format!("{}/ca/register_android.rs", name),
            ca_register_android,
        );
        router.register(&format!("{}/ca/request_sign.rs", name), ca_sign_request);
        router.register(&format!("{}/ca/request_reject.rs", name), ca_reject_request);
        router.register(&format!("{}/ca/get_admin.rs", name), ca_get_admin);
        router.register(
            &format!("{}/ca/refresh_certificate_search.rs", name),
            ca_refresh_certificate_search,
        );
        router.register(
            &format!("{}/ca/revoke_cert.rs", name),
            ca_revoke_certificate,
        );
        router.register(&format!("{}/ca/privacy.rs", name), ca_privacy);
        match &ca.config.sign_method {
            CertificateSigningMethod::Https(_) => {
                router.register(
                    &format!("{}/ca/view_cert.rs", name),
                    ca_view_user_https_cert,
                );
                router.register(&format!("{}/ca/list.rs", name), ca_list_https_requests);
            }
            CertificateSigningMethod::Ssh(_) => {
                router.register(&format!("{}/ca/view_cert.rs", name), ca_view_user_ssh_cert);
                router.register(&format!("{}/ca/list.rs", name), ca_list_ssh_requests);
            }
        }
    };

    match pki {
        PkiInstance::Pki(pki) => {
            router.register("/pki", pki_main_page);
            router.register("/pki/", pki_main_page2);
            router.register("/pki/privacy.rs", pki_privacy);
            for (name, ca) in &pki.all_ca {
                if let LocalOrRemoteCa::Local(ca) = ca {
                    register(router, &format!("/pki/{}", name), ca);
                }
            }
        }
        PkiInstance::Ca(ca) => {
            register(router, "", ca);
        }
    }
}

impl PkiInstance {
    /// Start any appliable web services
    pub async fn start_web_services(
        this: Arc<futures_util::lock::Mutex<Self>>,
        tasks: &mut tokio::task::JoinSet<Result<(), crate::webserver::ServiceError>>,
        hc: Arc<crate::webserver::HttpContext>,
    ) {
        let (http, https) = {
            let s = this.lock().await;
            let s: &PkiInstance = &s;
            match s {
                PkiInstance::Pki(pki) => (pki.http.clone(), pki.https.clone()),
                PkiInstance::Ca(ca) => (ca.http.clone(), ca.https.clone()),
            }
        };
        if let Some(http) = &http {
            service::log::info!("Listening http on port {}", http.port);

            if let Err(e) = crate::webserver::http_webserver(hc.clone(), http.port, tasks).await {
                service::log::error!("http web server errored {e}");
            }
        }

        if let Some(https) = &https {
            service::log::info!("Listening https on port {}", https.port);

            let tls_cert = https.certificate.to_owned();
            let https_cert = tls_cert.get_usable();

            if let Err(e) = crate::webserver::https_webserver(
                hc.clone(),
                https.port,
                https_cert,
                tasks,
                None,
                https.require_certificate,
            )
            .await
            {
                service::log::error!("https web server errored {}", e);
            }
        }
    }
}

#[cfg(test)]
/// Tests for the issuance policy that keeps a customer certificate from outranking the
/// authority that signs it.
mod issuance_policy_tests {
    use super::csr_policy_check;

    /// Build a signing request the way a customer would, carrying the given usages.
    ///
    /// The usages really do survive the round trip: `serialize_request` puts
    /// `extended_key_usages` into the `extensionRequest` attribute and the request parser
    /// reads them back out again, which is what makes this the live code path rather than a
    /// mock.
    fn request_with_usages(
        purposes: Vec<rcgen::ExtendedKeyUsagePurpose>,
    ) -> rcgen::CertificateSigningRequestParams {
        let keypair = rcgen::KeyPair::generate().expect("a test keypair");
        let mut params =
            rcgen::CertificateParams::new(vec!["customer.example.com".to_string()]).unwrap();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, "customer");
        params.extended_key_usages = purposes;
        let csr = params.serialize_request(&keypair).unwrap();
        rcgen::CertificateSigningRequestParams::from_der(csr.der())
            .expect("the generated request should parse")
    }

    #[test]
    fn an_ordinary_request_is_accepted() {
        let mut csr = request_with_usages(vec![rcgen::ExtendedKeyUsagePurpose::ClientAuth]);
        assert!(csr_policy_check(&mut csr).is_ok());
        assert!(
            matches!(csr.params.is_ca, rcgen::IsCa::NoCa),
            "an end entity certificate must never be a certificate authority"
        );
    }

    #[test]
    fn a_delegated_ocsp_signer_is_refused() {
        // A customer holding this could sign assertions that a revoked certificate is still
        // good, which is the authority's revocation story being told by someone else.
        let mut csr = request_with_usages(vec![rcgen::ExtendedKeyUsagePurpose::OcspSigning]);
        assert!(
            csr_policy_check(&mut csr).is_err(),
            "ocspSigning must not be obtainable by a customer"
        );
    }

    #[test]
    fn any_extended_key_usage_is_refused() {
        // `anyExtendedKeyUsage` empties the meaning of the key usage extension: the
        // certificate would be accepted for every purpose a relying party knows about.
        let mut csr = request_with_usages(vec![rcgen::ExtendedKeyUsagePurpose::Any]);
        assert!(
            csr_policy_check(&mut csr).is_err(),
            "anyExtendedKeyUsage must not be obtainable by a customer"
        );
    }

    #[test]
    fn a_request_mixing_in_an_unusable_usage_is_refused() {
        let mut csr = request_with_usages(vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::OcspSigning,
        ]);
        assert!(csr_policy_check(&mut csr).is_err());
    }
}
