//! The privacy statement page
//!
//! The page is generated rather than served as a static file so that the operator specific
//! parts can come from the configuration of the instance.

use crate::main_config::PrivacySettings;
use crate::utility::WebPageContext;
use crate::webserver::WebResponse;

use super::{page_head, LocalOrRemoteCa, PkiInstance};

/// The builder used by the containers of this page
type Container<'a> = &'a mut html::text_content::builders::DivisionBuilder;

/// The page that shows the privacy statement of a single certificate authority
pub async fn ca_privacy(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => {
            let mut pb = s.page.clone();
            pb.pop();
            pb.pop();
            let name = pb.file_name().unwrap().to_str().unwrap();
            match pki.all_ca.get(name) {
                Some(LocalOrRemoteCa::Local(ca)) => {
                    let ca_path = ca.config.get_pki_name().to_string();
                    privacy_page(
                        &s,
                        &ca_path,
                        ca.general.privacy.as_ref(),
                        &format!("{}{}ca", s.proxy, ca_path),
                    )
                }
                // A remote authority carries no settings of its own, the pki hosting it is
                // the closest match available.
                _ => privacy_page(
                    &s,
                    "",
                    pki.general.privacy.as_ref(),
                    &format!("{}pki", s.proxy),
                ),
            }
        }
        PkiInstance::Ca(ca) => privacy_page(
            &s,
            ca.config.get_pki_name(),
            ca.general.privacy.as_ref(),
            "?",
        ),
    }
}

/// The page that shows the privacy statement of a pki as a whole
pub async fn pki_privacy(s: WebPageContext) -> WebResponse {
    let mut pki = s.pki.lock().await;
    match std::ops::DerefMut::deref_mut(&mut pki) {
        PkiInstance::Pki(pki) => privacy_page(
            &s,
            "",
            pki.general.privacy.as_ref(),
            &format!("{}pki", s.proxy),
        ),
        PkiInstance::Ca(ca) => privacy_page(
            &s,
            "",
            ca.general.privacy.as_ref(),
            &format!("{}ca", s.proxy),
        ),
    }
}

/// Render the privacy statement page
///
/// The sections describing what the program records are always present, they follow from
/// how the software works. The sections that only the operator of an installation can
/// answer come from `privacy` and are left out while they are empty.
fn privacy_page(
    s: &WebPageContext,
    pki: &str,
    privacy: Option<&PrivacySettings>,
    back: &str,
) -> WebResponse {
    let mut html = html::root::Html::builder();
    html.head(|h| page_head(h, s, pki).title(|t| t.text("Privacy Statement")))
        .body(|b| {
            b.division(|d| {
                d.class("container");
                d.header(|h| {
                    h.division(|logo| {
                        logo.class("logo");
                        logo.division(|icon| icon.class("logo-icon").text("🔐"));
                        logo.division(|text| {
                            text.class("logo-text")
                                .heading_1(|t| t.text("Certificate Authority"))
                                .paragraph(|p| p.text("Privacy Statement"));
                            text
                        });
                        logo
                    });
                    h.division(|actions| {
                        actions.class("header-actions");
                        actions.anchor(|a| {
                            a.href(back.to_string())
                                .class("btn btn-secondary")
                                .text("Back to Main");
                            a
                        });
                        actions
                    });
                    h
                });
                d.division(|content| {
                    content.class("content-area");

                    if let Some(privacy) = privacy {
                        if !privacy.organization.is_empty() {
                            section(content, "Who operates this service", |body| {
                                paragraph(body, &privacy.organization);
                            });
                        }
                    }

                    section(
                        content,
                        "Information this certificate authority collects",
                        |body| {
                            paragraph(
                                body,
                                "A certificate authority exists to bind a public key to an \
                             identity, so the information below is collected and stored in \
                             order to issue and manage certificates.",
                            );
                            list(
                                body,
                                &[
                                    (
                                        "Request details",
                                        "the name, email address and phone number entered on the \
                                     request form are stored with the request so an \
                                     administrator can verify who is asking.",
                                    ),
                                    (
                                        "Public key material",
                                        "the certificate signing request or public key that is \
                                     submitted. Private keys are generated in the browser and \
                                     are never sent to this server unless they are uploaded on \
                                     purpose.",
                                    ),
                                    (
                                        "Issued certificates",
                                        "each certificate that is issued, so that it can be \
                                     downloaded again and so that its revocation status can be \
                                     published.",
                                    ),
                                    (
                                        "Revocation records",
                                        "when a certificate is revoked, the time and the reason \
                                     are stored and published through the OCSP responder.",
                                    ),
                                    (
                                        "Rejected requests",
                                        "a rejected request and the reason for the rejection are \
                                     kept so that the decision can be reviewed later.",
                                    ),
                                ],
                            );
                        },
                    );

                    section(content, "How the information is used", |body| {
                        list(
                            body,
                            &[
                                (
                                    "",
                                    "to verify and approve certificate requests, and to \
                                     contact the requester about a request.",
                                ),
                                (
                                    "",
                                    "to publish the status of issued certificates through the \
                                     OCSP responder.",
                                ),
                                (
                                    "",
                                    "to administer and secure the service, including \
                                     authenticating administrators.",
                                ),
                            ],
                        );
                        paragraph(
                            body,
                            "The information is not sold and it is not used for marketing. It \
                             is disclosed only as far as needed to operate the certificate \
                             authority, such as to the operators of the systems that a \
                             certificate gives access to.",
                        );
                    });

                    section(content, "Storage and security", |body| {
                        paragraph(
                            body,
                            "Requests, certificates and revocation data are kept in the \
                             storage backend configured for this installation. The \
                             application configuration can contain secrets, so it is \
                             protected with a password and, when a TPM 2.0 device is \
                             available, sealed so that only that machine can decrypt it. \
                             Private keys belonging to the certificate authority itself can be \
                             held in a hardware security module or on a smart card, so that \
                             signing operations never hand them to the server software.",
                        );
                    });

                    section(content, "Log files", |body| {
                        paragraph(
                            body,
                            "Requests are logged for operational and security purposes. Log \
                             entries may include the time of the request and which page was \
                             requested. How much is recorded depends on the log level \
                             configured for this installation.",
                        );
                    });

                    section(content, "Retention and your choices", |body| {
                        if let Some(privacy) = privacy {
                            if !privacy.retention.is_empty() {
                                paragraph(body, &privacy.retention);
                            }
                            if !privacy.lawful_basis.is_empty() {
                                paragraph(body, &privacy.lawful_basis);
                            }
                        }
                        paragraph(
                            body,
                            "A certificate is kept for at least as long as it is valid, \
                             because the revocation status of an expired certificate may still \
                             have to be answered. You can ask the operator to see the data \
                             associated with your requests, to correct it, or to revoke a \
                             certificate that was issued to you.",
                        );
                    });

                    if let Some(privacy) = privacy {
                        if !privacy.contact.is_empty() {
                            section(content, "Contact", |body| {
                                paragraph(body, &privacy.contact);
                            });
                        }
                        if !privacy.complaint.is_empty() {
                            section(content, "Complaints", |body| {
                                paragraph(body, &privacy.complaint);
                            });
                        }
                        if privacy.organization.is_empty()
                            && privacy.contact.is_empty()
                            && privacy.retention.is_empty()
                            && privacy.lawful_basis.is_empty()
                            && privacy.complaint.is_empty()
                        {
                            not_configured(content);
                        }
                    } else {
                        not_configured(content);
                    }

                    content.anchor(|a| {
                        a.href(back.to_string()).text("Back to main page");
                        a
                    });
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

/// Add one titled panel to the page
fn section(content: Container, title: &str, f: impl FnOnce(Container)) {
    content.division(|card| {
        card.class("ca-card");
        card.heading_3(|h| h.class("section-title").text(title.to_string()));
        f(card);
        card
    });
}

/// Add a plain paragraph to the page
fn paragraph(content: Container, text: &str) {
    content.paragraph(|p| p.text(text.to_string()));
}

/// Add a bulleted list to the page. An item with an empty opening phrase is rendered
/// without one.
fn list(content: Container, items: &[(&str, &str)]) {
    content.unordered_list(|list| {
        for (term, description) in items {
            list.list_item(|item| {
                if !term.is_empty() {
                    item.bold(|bold| bold.text(format!("{term}. ")));
                }
                item.text(description.to_string());
                item
            });
        }
        list
    });
}

/// Tell the operator that the operator specific parts of the statement are still missing
fn not_configured(content: Container) {
    section(content, "Operator specific information", |body| {
        paragraph(
            body,
            "The organisation operating this certificate authority, how to reach the person \
             responsible for privacy, the lawful basis for processing, the retention period \
             that applies here, and where to lodge a complaint are not filled in yet. They \
             are configured in the general.privacy settings of this installation and appear \
             on this page once provided.",
        );
    });
}
