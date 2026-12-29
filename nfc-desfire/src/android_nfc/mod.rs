use ::jni::objects::GlobalRef;
use eframe::egui;
#[cfg(target_os = "android")]
use egui_winit::winit;
use jni_min_helper::*;
use std::io;
use std::sync::Arc;
use std::sync::Mutex;
use winit::platform::android::activity::AndroidApp;
use zeroize::Zeroizing;

pub mod certificate;
mod desfire;
pub mod keystore;
pub mod keytypes;
pub mod provisioning;

use certificate::CertSummary;
use keytypes::{CardKeyAuth, CardKeyType};
use provisioning::{issuer_host, Authority, Discovery, Provisioning};

/// Where registration has got to.
///
/// The states are the screens of the flow: nothing is stored in the configuration at a
/// transition the holder has not seen, and the two steps that touch the network
/// ([`RegistrationStep::Submitting`] and [`RegistrationStep::CheckingStatus`]) hold no work
/// of their own because the work happens on a worker thread.
pub enum RegistrationStep {
    /// A link has arrived and has not been looked at yet.
    ///
    /// `RegisterActivity` runs `nativeDoCustomization` before it starts the activity that runs
    /// `android_main`, so on a cold start the deep link arrives while this app has no private
    /// directory open and cannot read who it has been told to trust. The link is recorded here
    /// and resolved by [`handle_register`], on the thread that has the trust list.
    Pending(String),
    /// Registration could not go ahead; the string is the reason to show the holder.
    Refused(String),
    /// A deep link named a host this device has never been told to trust. Nothing has been
    /// sent and nothing has been stored; the holder decides whether to ask it what certificate
    /// it uses.
    OfferAuthority(String),
    /// Asking the host for its certificate; still nothing stored.
    LearningAuthority(String),
    /// The host presented a certificate this device does not already trust, and the holder has
    /// to agree that it is the right one before anything is stored.
    ConfirmAuthority {
        host: String,
        presented: Box<CertSummary>,
    },
    /// A host the holder has agreed to trust.
    GotUrl(String),
    /// Asking who the device belongs to.
    GettingUserInput {
        name: String,
        email: String,
        phone: String,
        url: String,
    },
    /// Working out whether this device already holds a certificate.
    CheckCertificate(String),
    /// Generating the device key pair and its request.
    CreatingCsr,
    /// The request exists; the key is sealed and it is about to be sent.
    SubmitCsr {
        url: String,
        csr: String,
        pkey: Zeroizing<Vec<u8>>,
        name: String,
        email: String,
        phone: String,
    },
    /// The request is with the authority.
    Submitting(String),
    /// Submitted; waiting for an operator to approve it.
    WaitingForApproval(String),
    /// Asking the authority whether the certificate has been issued.
    CheckingStatus(String),
    /// The authority returned a certificate. Nothing is installed until the holder says so.
    ConfirmCertificate {
        url: String,
        summary: Box<CertSummary>,
    },
    /// A certificate is installed.
    AlreadyRegistered,
}

/// A piece of work for the network thread.
///
/// Everything here is owned by the job, including key material, so the UI thread never
/// blocks on a request: `reqwest::blocking` used to be called from inside
/// `eframe::App::update`, which is an application-not-responding dialog waiting to happen.
pub enum Job {
    SubmitCsr {
        url: String,
        csr: String,
        name: String,
        email: String,
        phone: String,
    },
    CheckStatus {
        url: String,
        serial: Vec<u8>,
        /// The device private key, needed to prove the returned certificate is ours.
        key_der: Zeroizing<Vec<u8>>,
    },
    /// Prove the installed certificate and key actually work against the authority.
    Ping {
        url: String,
        identity_pem: Zeroizing<Vec<u8>>,
    },
    /// Ask a host what certificate it presents, so the holder can decide whether to trust it.
    LearnAuthority { host: String },
}

/// What a [`Job`] came back with.
pub enum JobResult {
    /// `Ok(serial)` is the serial the authority issued the request under.
    Submitted(Result<Vec<u8>, String>),
    /// `Ok(None)` means the request is still waiting for approval.
    Status(Result<Option<CertSummary>, String>),
    Ping(Result<String, String>),
    /// What a host answered when asked for its certificate.
    Authority(Result<Discovery, String>),
}

lazy_static::lazy_static! {
    pub static ref NxpNfcInstance : Arc<Mutex<Option<NxpNfcLib>>> = Arc::new(Mutex::new(None));
    pub static ref Application : Arc<Mutex<Option<AndroidApp>>> = Arc::new(Mutex::new(None));
    pub static ref RegisterData : Arc<Mutex<Option<RegistrationStep>>> = Arc::new(Mutex::new(None));
}

/// Lock one of the process wide statics above.
///
/// A poisoned lock means some earlier operation panicked while holding it; the state behind
/// it is still the state the app has to carry on from, and panicking here would turn one
/// failure into a crash loop.
fn lock<T>(m: &Arc<Mutex<T>>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

/// The colour a message is drawn in when it reports a failure to the holder.
pub fn error_colour() -> egui::Color32 {
    egui::Color32::from_rgb(200, 80, 80)
}

/// Hand the registration deep link to the flow.
///
/// `RegisterActivity` is `exported` on the custom `registerscheme:` uri, so any page, QR code
/// or application on the device can fire it with any host. Nothing is decided here: the link
/// goes on the queue for [`handle_register`], which has the trust list and the screens, and no
/// host reaches the network or the settings until the holder has agreed to it.
pub fn start_registration(url: String) {
    log::info!("a registration link arrived, waiting for the application to look at it");
    *lock(&RegisterData) = Some(RegistrationStep::Pending(url));
}

/// Decide what to do with a link the holder has just delivered.
///
/// A host already approved goes straight through. One nobody has approved does not reach the
/// network: it becomes a question, which is what keeps an attacker who can fire deep links,
/// or print a QR code, from choosing this device's certificate authority.
fn resolve_link(trust: &Provisioning, url: &str) -> RegistrationStep {
    let host = url.strip_prefix("registerscheme://").unwrap_or(url);
    let Some(host) = issuer_host(host) else {
        log::warn!("refusing registration with an unusable host");
        return RegistrationStep::Refused(
            "the registration link did not name a usable host".to_string(),
        );
    };
    if trust.allows(&host) {
        log::info!("registering against {host}, an authority this device trusts");
        return RegistrationStep::GotUrl(host);
    }
    log::info!("{host} is not trusted here yet; asking the holder about it");
    RegistrationStep::OfferAuthority(host)
}

/// The device key pair for a new registration.
///
/// ECDSA P-384. The prototype generated RSA-4096 on the phone, which takes long enough that
/// the UI had to apologise with "this will take a while", and buys nothing over the
/// elliptic curve suite the authority already accepts (ecdsa-with-SHA384).
fn generate_keypair() -> Result<(rcgen::KeyPair, Zeroizing<Vec<u8>>), String> {
    let key_pair = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P384_SHA384)
        .map_err(|e| format!("unable to generate the device key: {e}"))?;
    let der = key_pair.serialize_der();
    Ok((key_pair, Zeroizing::new(der)))
}

fn generate_csr(action: String, name: String, email: String, phone: String) {
    let step = match build_csr(&name) {
        Ok((csr, pkey)) => RegistrationStep::SubmitCsr {
            url: action,
            csr,
            pkey,
            name,
            email,
            phone,
        },
        Err(e) => {
            log::error!("unable to prepare the certificate request: {e}");
            RegistrationStep::Refused(e)
        }
    };
    *lock(&RegisterData) = Some(step);
}

/// The request itself, separated from the thread that runs it so it can be tested.
fn build_csr(name: &str) -> Result<(String, Zeroizing<Vec<u8>>), String> {
    let (key_pair, pkey) = generate_keypair()?;
    let mut params = rcgen::CertificateParams::new(vec![name.to_string()])
        .map_err(|e| format!("unable to build the certificate request: {e}"))?;
    params.distinguished_name = rcgen::DistinguishedName::new();
    params
        .distinguished_name
        .push(rcgen::DnType::CommonName, name);
    // The request is self-signed with the subject key, so the suite is the key pair's own:
    // ECDSA P-384 with SHA-384, which is what the authority accepts for issuance.
    params.not_before = time::OffsetDateTime::now_utc();
    params.not_after = params.not_before + time::Duration::days(30);
    let req = params
        .serialize_request(&key_pair)
        .map_err(|e| format!("unable to sign the certificate request: {e}"))?;
    let der = req
        .pem()
        .map_err(|e| format!("unable to encode the certificate request: {e}"))?;
    Ok((der, pkey))
}

/// An error out of [`decode_hex`].
#[derive(Debug, PartialEq, Eq)]
pub enum HexError {
    /// Hex comes two characters to a byte.
    OddLength,
    /// A character that is not a hex digit.
    Invalid(char),
}

impl std::fmt::Display for HexError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            HexError::OddLength => write!(f, "hex string has an odd number of characters"),
            HexError::Invalid(c) => write!(f, "{c:?} is not a hex digit"),
        }
    }
}

/// Decode a hex string to a vec of bytes.
///
/// The input is server controlled: it is the serial the authority acknowledged, and it
/// arrives in a response body. The old implementation sliced `&s[i..i + 2]` two characters
/// at a time, so an odd length - or a multi byte character landing on a boundary - panicked
/// inside the registration flow.
pub fn decode_hex(s: &str) -> Result<Vec<u8>, HexError> {
    if s.len() % 2 != 0 {
        return Err(HexError::OddLength);
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for pair in s.as_bytes().chunks(2) {
        let hi = char::from(pair[0])
            .to_digit(16)
            .ok_or(HexError::Invalid(char::from(pair[0])))?;
        let lo = char::from(pair[1])
            .to_digit(16)
            .ok_or(HexError::Invalid(char::from(pair[1])))?;
        out.push((hi * 16 + lo) as u8);
    }
    Ok(out)
}

/// Encode a vec of bytes to a hex string with no separators
pub fn encode_hex(d: &[u8]) -> String {
    let serhex: Vec<String> = d.iter().map(|e| format!("{:02x}", e)).collect();
    serhex.join("")
}

/// Run a job on a worker thread, sending the outcome back to the application.
///
/// Every request goes through the pinned client built from the authorities this device's
/// holder approved, so there is no path to the network that accepts an unverified server.
pub(crate) fn dispatch(
    provisioning: &Provisioning,
    results: &std::sync::mpsc::Sender<JobResult>,
    job: Job,
) {
    let provisioning = provisioning.clone();
    let results = results.clone();
    let started = std::thread::Builder::new()
        .name("nfc-enrollment".to_string())
        .spawn(move || {
            let result = run_job(&provisioning, job);
            if results.send(result).is_err() {
                log::warn!("the application went away before a request could be reported");
            }
        });
    if let Err(e) = started {
        log::error!("unable to start the request thread: {e}");
    }
}

/// The blocking half of enrollment. Runs on a worker thread, never on the UI thread.
fn run_job(provisioning: &Provisioning, job: Job) -> JobResult {
    match job {
        Job::SubmitCsr {
            url,
            csr,
            name,
            email,
            phone,
        } => {
            let client = match provisioning.client(reqwest::blocking::ClientBuilder::new(), &url) {
                Ok(c) => c,
                Err(e) => return JobResult::Submitted(Err(e)),
            };
            let mut form = std::collections::HashMap::new();
            form.insert("csr", csr);
            form.insert("name", name);
            form.insert("email", email);
            form.insert("phone", phone);
            form.insert("smartcard", "1".to_string());
            match client
                .post(format!("https://{url}?action=register_android"))
                .form(&form)
                .send()
            {
                Err(e) => JobResult::Submitted(Err(format!("could not reach the authority: {e}"))),
                Ok(response) => {
                    log::debug!("the authority answered the request with a status");
                    match response.bytes() {
                        Err(e) => JobResult::Submitted(Err(format!(
                            "the authority did not send a complete answer: {e}"
                        ))),
                        Ok(body) => {
                            let body = String::from_utf8_lossy(&body).into_owned();
                            // The answer is `serial=<hex>`; anything else, including a
                            // plausible looking error page, is a failure to submit.
                            let parsed = url_encoded_data::UrlEncodedData::parse_str(&body);
                            let serials = parsed.get("serial");
                            match serials.as_ref().and_then(|s| s.first()) {
                                Some(serial) => match decode_hex(serial) {
                                    Ok(serial) if !serial.is_empty() => {
                                        log::info!("request submitted under a new serial");
                                        JobResult::Submitted(Ok(serial))
                                    }
                                    Ok(_) => JobResult::Submitted(Err(
                                        "the authority acknowledged an empty serial".to_string(),
                                    )),
                                    Err(e) => JobResult::Submitted(Err(format!(
                                        "the serial the authority returned is not usable: {e}"
                                    ))),
                                },
                                None => JobResult::Submitted(Err(
                                    "the authority did not acknowledge the request".to_string(),
                                )),
                            }
                        }
                    }
                }
            }
        }
        Job::CheckStatus {
            url,
            serial,
            key_der,
        } => {
            let client = match provisioning.client(reqwest::blocking::ClientBuilder::new(), &url) {
                Ok(c) => c,
                Err(e) => return JobResult::Status(Err(e)),
            };
            let request = format!(
                "https://{url}?action=register_android&check=1&type=pem&serial={}",
                encode_hex(&serial)
            );
            match client.get(request).send() {
                Err(e) => JobResult::Status(Err(format!("could not reach the authority: {e}"))),
                Ok(response) => match response.bytes() {
                    Err(e) => JobResult::Status(Err(format!(
                        "the authority did not send a complete answer: {e}"
                    ))),
                    Ok(body) => {
                        let body = String::from_utf8_lossy(&body).into_owned();
                        // Not approved yet is a normal answer to a poll, and the text of an
                        // error page must not be mistaken for a certificate.
                        if !body.contains("-----BEGIN CERTIFICATE-----") {
                            log::debug!("the request has not been approved yet");
                            return JobResult::Status(Ok(None));
                        }
                        match certificate::validate(&body, &serial, &key_der) {
                            Ok(summary) => JobResult::Status(Ok(Some(summary))),
                            Err(e) => {
                                log::warn!("refusing the certificate the authority returned");
                                JobResult::Status(Err(e))
                            }
                        }
                    }
                },
            }
        }
        Job::Ping { url, identity_pem } => {
            let identity = match reqwest::Identity::from_pem(identity_pem.as_slice()) {
                Ok(i) => i,
                Err(_) => {
                    return JobResult::Ping(Err(
                        "the installed certificate and key cannot be used together".to_string(),
                    ))
                }
            };
            let client = match provisioning.client(
                reqwest::blocking::ClientBuilder::new().identity(identity),
                &url,
            ) {
                Ok(c) => c,
                Err(e) => return JobResult::Ping(Err(e)),
            };
            log::info!("checking the installed credential against the authority");
            match client.get(format!("https://{url}")).send() {
                Err(e) => JobResult::Ping(Err(format!("could not reach the authority: {e}"))),
                Ok(response) => {
                    let status = response.status();
                    JobResult::Ping(Ok(format!("the authority answered with {status}")))
                }
            }
        }
        Job::LearnAuthority { host } => {
            // The whole of this job is one handshake and one certificate; see
            // `provisioning::discover` for why it is the only place a certificate goes
            // unchecked, and note that it cannot store anything.
            log::info!("asking {host} which certificate authority it uses");
            JobResult::Authority(provisioning::discover(&host))
        }
    }
}

/// Draw the current registration state and advance it.
///
/// Returns whether registration is in progress at all.
pub fn handle_register(app: &mut super::DemoApp, ui: &mut eframe::egui::Ui) -> bool {
    let mut rd = lock(&RegisterData);
    let Some(a) = rd.as_mut() else {
        return false;
    };

    // Anything the worker thread finished since the last frame, applied before drawing.
    while let Ok(result) = app.job_results.try_recv() {
        match result {
            JobResult::Submitted(res) => {
                if let RegistrationStep::Submitting(url) = a {
                    let url = url.clone();
                    match res {
                        Ok(serial) => {
                            if let Ok(settings) = app.settings.as_mut() {
                                settings.cert_serial.replace(serial);
                            }
                            app.save_settings();
                            *a = RegistrationStep::WaitingForApproval(url);
                        }
                        Err(e) => *a = RegistrationStep::Refused(e),
                    }
                }
            }
            JobResult::Status(res) => {
                if let RegistrationStep::CheckingStatus(url) = a {
                    let url = url.clone();
                    match res {
                        Ok(Some(summary)) => {
                            *a = RegistrationStep::ConfirmCertificate {
                                url,
                                summary: Box::new(summary),
                            };
                        }
                        Ok(None) => {
                            app.note("Still waiting for the operator to approve the request.");
                            *a = RegistrationStep::WaitingForApproval(url);
                        }
                        Err(e) => {
                            app.note(e);
                            *a = RegistrationStep::WaitingForApproval(url);
                        }
                    }
                }
            }
            JobResult::Ping(res) => match res {
                Ok(message) => app.note(message),
                Err(e) => app.note(e),
            },
            JobResult::Authority(res) => {
                if let RegistrationStep::LearningAuthority(host) = a {
                    let host = host.clone();
                    match res {
                        // The host's certificate chained to a root this phone already trusts,
                        // so there is no fingerprint that would mean anything to compare and
                        // nothing to decide beyond the host itself. The choice is still
                        // recorded, because every later request has to be pinned to it.
                        Ok(Discovery::Public) => {
                            match app.provisioning.grant(Authority::public(host.clone())) {
                                Ok(()) => *a = RegistrationStep::GotUrl(host),
                                Err(e) => {
                                    *a = RegistrationStep::Refused(format!(
                                        "{host} could not be added to this device: {e}. Nothing \
                                         was stored."
                                    ))
                                }
                            }
                        }
                        Ok(Discovery::Presented(presented)) => {
                            *a = RegistrationStep::ConfirmAuthority {
                                host,
                                presented: Box::new(presented),
                            };
                        }
                        Err(e) => *a = RegistrationStep::Refused(e),
                    }
                }
            }
        }
    }

    // A link that has not been looked at yet is decided here rather than in the deep link
    // handler, which can run before this thread has a trust list to consult. Resolving it now
    // means the holder sees the question about it in the same frame it arrived.
    if let RegistrationStep::Pending(url) = a {
        let url = url.clone();
        *a = resolve_link(&app.provisioning, &url);
    }

    // Set by a button handler and applied once the borrow of the state above is over.
    let mut dismiss = false;

    match a {
        RegistrationStep::Pending(_) => {
            // Resolved just above; this only shows if the resolution was reached with a link
            // still queued, which a frame later is not.
            ui.label("Checking the authorities this device trusts…");
        }
        RegistrationStep::Refused(reason) => {
            ui.colored_label(
                error_colour(),
                egui::RichText::new(reason.clone()).size(crate::DemoApp::font_size()),
            );
            ui.label(
                "Nothing was stored. To enrol here, this device has to be told to trust the \
                 authority: scan the code it provides, or add its certificate under \"Trusted \
                 authorities\" on the main screen.",
            );
            if ui.button("Dismiss").clicked() {
                dismiss = true;
            }
        }
        RegistrationStep::OfferAuthority(host) => {
            // Copied out before anything reassigns the state, which borrows `host`.
            let host = host.clone();
            ui.label(
                egui::RichText::new(format!("Something wants this device to enrol with {host}."))
                    .size(crate::DemoApp::font_size()),
            );
            ui.label(
                "This device has not been told to trust that host. Nothing has been sent to it \
                 and nothing has been stored.",
            );
            ui.label("If you did not start this, choose Ignore.");
            let ask = ui
                .button(format!("Ask {host} which certificate it uses"))
                .clicked();
            let ignore = ui.button("Ignore").clicked();
            if ask {
                dispatch(
                    &app.provisioning,
                    &app.job_results_send,
                    Job::LearnAuthority { host: host.clone() },
                );
                *a = RegistrationStep::LearningAuthority(host);
            } else if ignore {
                log::info!("the holder declined to contact {host}");
                dismiss = true;
            }
        }
        RegistrationStep::LearningAuthority(_) => {
            ui.label("Asking the authority which certificate it uses…");
        }
        RegistrationStep::ConfirmAuthority { host, presented } => {
            let host = host.clone();
            let presented = presented.clone();
            ui.label(
                egui::RichText::new("This device does not trust this authority yet.")
                    .size(crate::DemoApp::font_size()),
            );
            ui.label(format!("Host: {host}"));
            ui.label(format!("Certificate: {}", presented.subject));
            ui.label(format!("Issued by: {}", presented.issuer));
            ui.label(format!(
                "Valid: {} to {}",
                presented.not_before, presented.not_after,
            ));
            ui.label(format!("Fingerprint: {}", presented.fingerprint));
            ui.label(format!(
                "Compare the fingerprint with the one your authority published, over a channel \
                 an attacker does not control. Trusting it means this device accepts this \
                 certificate as the authority for {host} until you remove it.",
            ));
            let trust = ui.button("Trust this authority").clicked();
            let refuse = ui.button("Not this authority").clicked();
            if trust {
                match app
                    .provisioning
                    .grant(Authority::pinned(host.clone(), &presented))
                {
                    Ok(()) => {
                        log::info!(
                            "the holder approved {} as the authority for {host}",
                            presented.fingerprint
                        );
                        *a = RegistrationStep::GotUrl(host);
                    }
                    Err(e) => {
                        log::error!("unable to record the approval for {host}: {e}");
                        *a = RegistrationStep::Refused(format!(
                            "{host} could not be recorded on this device: {e}. Nothing was \
                             stored."
                        ));
                    }
                }
            } else if refuse {
                log::info!("the holder refused to trust {host}");
                app.note("The authority was not trusted. Nothing was stored.");
                dismiss = true;
            }
        }
        RegistrationStep::GotUrl(host) => {
            // Nothing to draw for this state; it exists so the host is recorded before the
            // details are asked for.
            let host = host.clone();
            if let Ok(settings) = app.settings.as_mut() {
                settings.server_url.replace(host.clone());
            }
            app.save_settings();
            *a = RegistrationStep::CheckCertificate(host);
        }
        RegistrationStep::GettingUserInput {
            name,
            email,
            phone,
            url,
        } => {
            ui.label("This device is not enrolled yet.");
            ui.label("Name");
            ui.text_edit_singleline(name);
            ui.label("Email");
            ui.text_edit_singleline(email);
            ui.label("Phone");
            ui.text_edit_singleline(phone);
            let url2 = url.to_string();
            let name2 = name.to_string();
            let email2 = email.to_string();
            let phone2 = phone.to_string();
            if ui.button("Request certificate").clicked() {
                // Key generation runs on its own thread so the screen stays responsive.
                std::thread::spawn(move || generate_csr(url2, name2, email2, phone2));
                *a = RegistrationStep::CreatingCsr;
            }
        }
        RegistrationStep::CheckCertificate(action) => {
            let action2 = action.to_owned();
            let next = match app.settings.as_mut() {
                Ok(settings) => {
                    if settings.get_cert().is_some() {
                        RegistrationStep::AlreadyRegistered
                    } else if settings.csr_der.is_none() {
                        RegistrationStep::GettingUserInput {
                            name: String::new(),
                            email: String::new(),
                            phone: String::new(),
                            url: action2,
                        }
                    } else {
                        RegistrationStep::WaitingForApproval(action2)
                    }
                }
                Err(_) => RegistrationStep::Refused(app_settings_missing()),
            };
            *a = next;
        }
        RegistrationStep::CreatingCsr => {
            ui.label("Creating a key pair for this device…");
        }
        RegistrationStep::SubmitCsr {
            url,
            csr,
            pkey,
            name,
            email,
            phone,
        } => {
            ui.label("Sending the request to the authority…");
            // The private key is sealed before the request leaves the phone, so a submission
            // that dies half way through still leaves a usable device, and the key never
            // reaches the configuration file in the clear.
            match app.nfc.wrap_device_key(pkey.as_slice()) {
                Ok(wrapped) => {
                    let url = url.clone();
                    let csr = csr.clone();
                    let name = name.to_string();
                    let email = email.to_string();
                    let phone = phone.to_string();
                    if let Ok(settings) = app.settings.as_mut() {
                        settings.device_key.replace(wrapped);
                        // Any key left over from before this one is no longer usable.
                        settings.cert_keypair.take();
                        settings.csr_der.replace(csr.clone());
                    }
                    app.save_settings();
                    dispatch(
                        &app.provisioning,
                        &app.job_results_send,
                        Job::SubmitCsr {
                            url: url.clone(),
                            csr,
                            name,
                            email,
                            phone,
                        },
                    );
                    *a = RegistrationStep::Submitting(url);
                }
                Err(e) => {
                    log::error!("unable to protect the new device key: {e}");
                    *a = RegistrationStep::Refused(format!(
                        "This device could not protect its new private key ({e}). Nothing was \
                         sent to the authority."
                    ));
                }
            }
        }
        RegistrationStep::Submitting(_) => {
            ui.label("Sending the request to the authority…");
        }
        RegistrationStep::WaitingForApproval(action) => {
            let action2 = action.to_owned();
            let serial = app
                .settings
                .as_ref()
                .ok()
                .and_then(|s| s.cert_serial.clone());
            ui.label("The request has been sent.");
            match &serial {
                Some(serial) => ui.label(format!("Serial {}", certificate::colon_hex(serial))),
                None => ui.label("Serial unknown"),
            };
            ui.label("An operator has to approve it before this device gets a certificate.");
            if ui.button("Check now").clicked() {
                let url = action2.clone();
                match (serial, app.device_key_der()) {
                    (Some(serial), Ok(key_der)) => {
                        dispatch(
                            &app.provisioning,
                            &app.job_results_send,
                            Job::CheckStatus {
                                url: url.clone(),
                                serial,
                                key_der,
                            },
                        );
                        *a = RegistrationStep::CheckingStatus(url);
                    }
                    (_, Err(e)) => {
                        app.note(format!("Cannot check the request without its key: {e}"));
                    }
                    (None, _) => {
                        app.note("The serial of this device's request was never recorded.");
                    }
                }
            }
            if ui.button("Start over").clicked() {
                if let Ok(settings) = app.settings.as_mut() {
                    settings.csr_der.take();
                }
                app.save_settings();
                *a = RegistrationStep::CheckCertificate(action2);
            }
        }
        RegistrationStep::CheckingStatus(_) => {
            ui.label("Asking the authority about the request…");
        }
        RegistrationStep::ConfirmCertificate { url, summary } => {
            ui.label(
                egui::RichText::new("The authority has issued a certificate.")
                    .size(crate::DemoApp::font_size()),
            );
            ui.label(format!("Issued to: {}", summary.subject));
            ui.label(format!("By: {}", summary.issuer));
            ui.label(format!("Serial: {}", summary.serial));
            ui.label(format!(
                "Valid: {} to {}",
                summary.not_before, summary.not_after,
            ));
            ui.label(format!("Fingerprint: {}", summary.fingerprint));
            ui.label(
                "Compare the fingerprint with the one the operator approved. Only install \
                 this certificate if they match.",
            );
            // Decided and copied out before anything reassigns the state, because `url` and
            // `summary` above borrow from it.
            let install = ui.button("Install certificate").clicked();
            let reject = ui.button("Not this certificate").clicked();
            let pem = summary.pem.clone();
            if install {
                if let Ok(settings) = app.settings.as_mut() {
                    settings.certificate.replace(pem);
                }
                app.save_settings();
                *a = RegistrationStep::AlreadyRegistered;
            } else if reject {
                app.note("The certificate was not installed. The request is still pending.");
                *a = RegistrationStep::WaitingForApproval(url.clone());
            }
        }
        RegistrationStep::AlreadyRegistered => {
            ui.label("This device is enrolled.");
            if let Some(certificate) = app
                .settings
                .as_ref()
                .ok()
                .and_then(|s| s.certificate.clone())
            {
                match certificate::summarize(&certificate) {
                    Ok(s) => {
                        ui.label(format!("Issued to: {}", s.subject));
                        ui.label(format!("Valid until: {}", s.not_after));
                        ui.label(format!("Fingerprint: {}", s.fingerprint));
                    }
                    Err(e) => {
                        ui.colored_label(
                            error_colour(),
                            format!("The installed certificate cannot be read: {e}"),
                        );
                    }
                }
            }
            if app
                .settings
                .as_ref()
                .ok()
                .and_then(|s| s.server_url.clone())
                .is_some()
            {
                if ui.button("Check connection").clicked() {
                    match (
                        app.settings
                            .as_ref()
                            .ok()
                            .and_then(|s| s.server_url.clone()),
                        app.identity_pem(),
                    ) {
                        (Some(url), Ok(identity_pem)) => {
                            dispatch(
                                &app.provisioning,
                                &app.job_results_send,
                                Job::Ping { url, identity_pem },
                            );
                        }
                        (None, _) => app.note("No authority is configured on this device."),
                        (_, Err(e)) => app.note(format!("Cannot prove the connection: {e}")),
                    }
                }
                // Registration is finished, so let the holder back out to the card screen;
                // without this the flow would keep owning the display for ever.
                if ui.button("Read a card").clicked() {
                    dismiss = true;
                }
            }
        }
    }
    if dismiss {
        rd.take();
    }
    true
}

fn app_settings_missing() -> String {
    "The app could not read its own settings, so it cannot enrol.".to_string()
}

/// The activity context, for calls the library needs it for.
fn get_context<'a>() -> Result<jni::objects::JObject<'a>, io::Error> {
    let mut ac = lock(&Application);
    let ac: Option<&mut AndroidApp> = ac.as_mut();
    if let Some(ac) = ac {
        let context = unsafe {
            jni::objects::JObject::from_raw(ac.activity_as_ptr() as *mut jni::sys::_jobject)
        };
        Ok(context)
    } else {
        Err(io::Error::other("Context not created yet"))
    }
}

/// Maps unexpected JNI errors to `std::io::Error`.
/// (`From<jni::errors::Error>` cannot be implemented for `std::io::Error`
/// here because of the orphan rule). Side effect: `jni_last_cleared_ex()`.
#[inline(always)]
pub(crate) fn jerr(env: &mut jni::JNIEnv, err: jni::errors::Error) -> io::Error {
    use ::jni::errors::Error::*;
    if let JavaException = err {
        let err = jni_min_helper::jni_clear_ex(err);
        jni_min_helper::jni_last_cleared_ex()
            .ok_or(JavaException)
            .and_then(|ex| Ok((ex.get_class_name(env)?, ex.get_throwable_msg(env)?)))
            .map(|(cls, msg)| {
                if cls.contains("SecurityException") {
                    io::Error::new(io::ErrorKind::PermissionDenied, msg)
                } else if cls.contains("IllegalArgumentException") {
                    io::Error::new(io::ErrorKind::InvalidInput, msg)
                } else {
                    io::Error::other(format!("{cls}: {msg}"))
                }
            })
            .unwrap_or(io::Error::other(err))
    } else {
        io::Error::other(err)
    }
}

fn get_class<'a, 'b>(
    env: &'a mut jni::JNIEnv<'b>,
    context: jni::objects::JObject,
    name: &str,
) -> Result<jni::objects::JClass<'b>, io::Error> {
    let context2 = unsafe { jni::objects::JObject::from_raw(context.as_raw()) };
    let activity_class = env.get_object_class(context2).map_err(|e| jerr(env, e))?;
    let get_class_loader_method = env
        .get_method_id(
            activity_class,
            "getClassLoader",
            "()Ljava/lang/ClassLoader;",
        )
        .map_err(|e| jerr(env, e))?;
    let context2 = unsafe { jni::objects::JObject::from_raw(context.as_raw()) };

    let loader = try_call_object_method(env, context2, get_class_loader_method, &[])?;
    let loader_class: jni::objects::JObject = env
        .find_class("java/lang/ClassLoader")
        .map_err(|e| jerr(env, e))?
        .into();
    let lcc: jni::objects::JClass = loader_class.into();
    let load_class_method = env
        .get_method_id(lcc, "loadClass", "(Ljava/lang/String;)Ljava/lang/Class;")
        .map_err(|e| jerr(env, e))?;
    //com/nxp/nfclib/NxpNfcLib
    //com/moron/ModdedNativeActivity
    let name: jni::objects::JObject = env.new_string(name).map_err(|e| jerr(env, e))?.into();
    let session_class: jni::objects::JClass = try_call_object_method(
        env,
        loader,
        load_class_method,
        &[jni::objects::JValue::Object(&name).to_jni()],
    )?
    .into();
    Ok(session_class)
}

#[ouroboros::self_referencing]
pub struct Java {
    app: AndroidApp,
    java: jni::JavaVM,
    #[borrows(java)]
    #[not_covariant]
    env: jni::JNIEnv<'this>,
}

impl Java {
    /// Use the java environment with a closure that returns a type. Generally used to make calls to java code.
    pub fn use_env<T, F: FnOnce(&mut jni::JNIEnv, jni::objects::JObject) -> T>(
        &mut self,
        f: F,
    ) -> T {
        let context = unsafe {
            jni::objects::JObject::from_raw(
                self.borrow_app().activity_as_ptr() as *mut jni::sys::_jobject
            )
        };
        self.with_env_mut(|a| f(a, context))
    }

    /// Retrieve a clone of the androidapp object
    pub fn get_app(&self) -> AndroidApp {
        self.borrow_app().clone()
    }

    /// Make a new java object using the androidapp object
    pub fn make(app: &AndroidApp) -> Self {
        {
            let mut ac = lock(&Application);
            *ac = Some(app.clone());
        }
        let vm = unsafe {
            jni::JavaVM::from_raw(app.vm_as_ptr() as *mut *const jni::sys::JNIInvokeInterface_)
        }
        .unwrap();
        JavaBuilder {
            app: app.clone(),
            java: vm,
            env_builder: |java: &jni::JavaVM| java.attach_current_thread_permanently().unwrap(),
        }
        .build()
    }
}

fn try_call_object_method<'a, 'b>(
    env: &mut jni::JNIEnv<'a>,
    obj: jni::objects::JObject<'b>,
    method_id: jni::objects::JMethodID,
    args: &[jni::sys::jvalue],
) -> Result<jni::objects::JObject<'a>, io::Error> {
    // XXX: Wow, it's pretty terrible that any function call that returns an object requires allocating a String for the JavaType...
    let e = match unsafe {
        env.call_method_unchecked(obj, method_id, jni::signature::ReturnType::Object, args)
    } {
        Err(jni::errors::Error::JavaException) => {
            env.exception_describe().map_err(|e| jerr(env, e))?;
            env.exception_clear().map_err(|e| jerr(env, e))?;
            Err(io::Error::other(anyhow::anyhow!("JNI: Exception")))
        }
        Err(err) => Err(io::Error::other(err)),
        Ok(ok) => Ok(ok),
    };
    match e? {
        jni::objects::JValueGen::Object(o) => Ok(o),
        _ => Err(io::Error::other(anyhow::anyhow!(
            "JNI: unexpected return type"
        ))),
    }
}

pub struct TapLinx {
    java: Arc<Mutex<Java>>,
}

impl TapLinx {
    pub fn make_new(app: &AndroidApp) -> Self {
        let java = Java::make(app);
        let java = Arc::new(Mutex::new(java));
        Self::new(java)
    }

    /// constructs a new Self with the protected java instance
    fn new(java: Arc<Mutex<Java>>) -> Self {
        Self { java }
    }

    /// Get the taplinx version
    pub fn get_version(&self) -> Result<String, io::Error> {
        let mut java = lock(&self.java);
        java.use_env(|env, context| {
            let session_class = get_class(env, context, "com/nxp/nfclib/NxpNfcLib")?;
            let ver = env
                .call_static_method(
                    session_class,
                    "getTaplinxVersion",
                    "()Ljava/lang/String;",
                    &[],
                )
                .map_err(|e| jerr(env, e))?;
            let ver = ver.l().map_err(|e| jerr(env, e))?;
            let ver = ver.get_string(env).map_err(|e| jerr(env, e))?;
            Ok::<String, io::Error>(ver)
        })
    }

    /// Seal a device private key with this install's Android Keystore key.
    pub fn wrap_device_key(&self, plaintext: &[u8]) -> Result<keystore::Wrapped, io::Error> {
        let mut java = lock(&self.java);
        java.use_env(|env, _context| keystore::wrap(env, keystore::DEVICE_KEY_ALIAS, plaintext))
    }

    /// Recover a device private key sealed by [`Self::wrap_device_key`].
    pub fn unwrap_device_key(
        &self,
        wrapped: &keystore::Wrapped,
    ) -> Result<Zeroizing<Vec<u8>>, io::Error> {
        let mut java = lock(&self.java);
        java.use_env(|env, _context| keystore::unwrap(env, wrapped))
    }

    /// Get the taplinx instance
    pub fn load_instance(&mut self) -> Result<(), io::Error> {
        let mut java = lock(&self.java);
        java.use_env(|env, context| {
            let session_class = get_class(env, context, "com/nxp/nfclib/NxpNfcLib")?;
            let ver = env
                .call_static_method(
                    session_class,
                    "getInstance",
                    "()Lcom/nxp/nfclib/NxpNfcLib;",
                    &[],
                )
                .get_object(env)
                .map_err(|e| jerr(env, e))?;
            let ver = env.new_global_ref(&ver).map_err(|e| jerr(env, e))?;
            let i = NxpNfcLib { inner: ver.into() };
            {
                let mut m = lock(&NxpNfcInstance);
                *m = Some(i);
            }
            Ok::<(), io::Error>(())
        })
    }

    /// Register the activity
    pub fn register_activity(&mut self, key: &str, keyo: &str) -> Result<(), io::Error> {
        let mut m = lock(&NxpNfcInstance);
        let m: Option<&mut NxpNfcLib> = m.as_mut();
        if let Some(i) = m {
            let mut java = lock(&self.java);
            let r = i.register_activity(&mut java, key, keyo);
            match &r {
                Ok(()) => log::debug!("registered with the nfclib"),
                Err(e) => log::error!("unable to register with the nfclib: {e}"),
            }
            r
        } else {
            Err(io::Error::other("NxpNfcLib not created yet"))
        }
    }
}

pub struct NxpNfcLib {
    /// The NxpNfcLib java object
    inner: GlobalRef,
}

/// What it takes to authenticate to one key slot of a card application.
#[derive(Clone, Debug)]
pub struct CardCredentials {
    /// The application to select before authenticating.
    pub aid: Vec<u8>,
    /// The authentication scheme the slot uses.
    pub auth: CardKeyAuth,
    /// The kind of key the slot holds.
    pub key_type: CardKeyType,
    /// Which of the application's key slots to authenticate to. DESFire applications have
    /// up to fifteen; they are not interchangeable, and the authority picks one when it
    /// defines the application.
    pub slot: u8,
    /// The key itself.
    pub key: Zeroizing<Vec<u8>>,
}

#[enum_dispatch::enum_dispatch]
pub trait CardTrait {
    /// Select the card application
    fn select_application(
        &self,
        env: &mut jni::JNIEnv,
        app: Option<&[u8]>,
    ) -> Result<(), io::Error>;
    /// Authenticate to one key slot of the selected application.
    ///
    /// There is no default key. Authenticating with the all-zero factory key - which the
    /// library applied whenever a caller passed `None` - proves only that nobody has ever
    /// put a key on the card, and it is indistinguishable to the holder from real
    /// authentication. A card that refuses the key is a card this app cannot use, and that
    /// has to be reported rather than worked around.
    fn authenticate(
        &self,
        env: &mut jni::JNIEnv,
        auth: CardKeyAuth,
        key_type: CardKeyType,
        slot: u8,
        key: &[u8],
    ) -> Result<(), io::Error>;
    /// List applications
    fn list_applications(&self, env: &mut jni::JNIEnv) -> Result<Vec<Vec<u8>>, io::Error>;
}

#[enum_dispatch::enum_dispatch(CardTrait)]
pub enum CardInstance {
    DesFireEv1(desfire::Ev1),
}

/// The card families the shipped NXP library can report.
///
/// The names of the variants are the Rust spelling; [`CardType::java_name`] gives the
/// `com.nxp.nfclib.CardType` constant each one corresponds to, and that mapping is the
/// whole point of the enum: `getCardType` hands back the Java enum's `name()`, and the
/// client used to recognise exactly one string (`"DESFireEV1"`), so everything else became
/// `Unknown` and was rejected as "unhandled card type".
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CardType {
    DesFireEv1,
    DesFireEv2,
    DesFireEv3,
    DesFireEv3C,
    DesFireLight,
    ICode3,
    ICode3Tt,
    ICodeDna,
    ICodeSLI,
    ICodeSLIL,
    ICodeSLIS,
    ICodeSLIX,
    ICodeSLIX2,
    ICodeSLIXL,
    ICodeSLIXS,
    MifareClassic,
    MifareClassicEv1,
    MifareDuox,
    MifareIdentity,
    MifareUltralightAes,
    Ntag203x,
    Ntag210,
    Ntag210u,
    Ntag212,
    Ntag213,
    Ntag213f,
    Ntag213TagTamper,
    Ntag215,
    Ntag216,
    Ntag216f,
    Ntag223Dna,
    Ntag223DnaStatusDetect,
    Ntag224Dna,
    Ntag224DnaStatusDetect,
    Ntag413Dna,
    Ntag424Dna,
    Ntag424DnaTagTamper,
    Ntag5Boost,
    Ntag5Link,
    Ntag5Switch,
    NtagI2c1k,
    NtagI2c2k,
    NtagI2cPlus1k,
    NtagI2cPlus2k,
    NtagXdna,
    PlusEv1Sl0,
    PlusEv1Sl1,
    PlusEv1Sl3,
    PlusEv2Sl0,
    PlusEv2Sl1,
    PlusEv2Sl3,
    PlusSl0,
    PlusSl1,
    PlusSl3,
    UltraLight,
    UltraLightC,
    UltraLightEv1_11,
    UltraLightEv1_21,
    UltraLightNano40,
    UltraLightNano48,
    Unknown,
}

/// `(java constant, rust type)` for every `com.nxp.nfclib.CardType` in the shipped library.
///
/// Read off `classes.jar` inside `libs/NxpNfcAndroidLib-release-protected.aar` with `javap`,
/// not from memory. The tests below keep both directions honest.
const CARD_TYPES: [(&str, CardType); 61] = [
    ("DESFireEV1", CardType::DesFireEv1),
    ("DESFireEV2", CardType::DesFireEv2),
    ("DESFireEV3", CardType::DesFireEv3),
    ("DESFireEV3C", CardType::DesFireEv3C),
    ("MifareDUOX", CardType::MifareDuox),
    ("MIFAREIdentity", CardType::MifareIdentity),
    ("Ultralight", CardType::UltraLight),
    ("UltralightC", CardType::UltraLightC),
    ("UltralightEV1_11", CardType::UltraLightEv1_11),
    ("UltralightEV1_21", CardType::UltraLightEv1_21),
    ("NTag203X", CardType::Ntag203x),
    ("NTag210", CardType::Ntag210),
    ("NTag210u", CardType::Ntag210u),
    ("NTag213", CardType::Ntag213),
    ("NTag212", CardType::Ntag212),
    ("NTag215", CardType::Ntag215),
    ("NTag216", CardType::Ntag216),
    ("NTag213F", CardType::Ntag213f),
    ("NTag216F", CardType::Ntag216f),
    ("NTagI2C1K", CardType::NtagI2c1k),
    ("NTagI2C2K", CardType::NtagI2c2k),
    ("NTagI2CPlus1K", CardType::NtagI2cPlus1k),
    ("NTagI2CPlus2K", CardType::NtagI2cPlus2k),
    ("NTag413DNA", CardType::Ntag413Dna),
    ("NTagXDNA", CardType::NtagXdna),
    ("NTag213TagTamper", CardType::Ntag213TagTamper),
    ("UnknownCard", CardType::Unknown),
    ("MIFAREClassic", CardType::MifareClassic),
    ("MIFAREClassicEV1", CardType::MifareClassicEv1),
    ("ICodeSLI", CardType::ICodeSLI),
    ("ICodeSLIL", CardType::ICodeSLIL),
    ("ICodeSLIS", CardType::ICodeSLIS),
    ("ICodeSLIX", CardType::ICodeSLIX),
    ("ICodeSLIX2", CardType::ICodeSLIX2),
    ("ICode3", CardType::ICode3),
    ("ICode3TT", CardType::ICode3Tt),
    ("ICodeSLIXL", CardType::ICodeSLIXL),
    ("ICodeSLIXS", CardType::ICodeSLIXS),
    ("ICodeDNA", CardType::ICodeDna),
    ("NTAG5Boost", CardType::Ntag5Boost),
    ("NTAG5Link", CardType::Ntag5Link),
    ("NTAG5Switch", CardType::Ntag5Switch),
    ("PlusSL3", CardType::PlusSl3),
    ("PlusSL0", CardType::PlusSl0),
    ("PlusSL1", CardType::PlusSl1),
    ("PlusEV1SL3", CardType::PlusEv1Sl3),
    ("PlusEV1SL0", CardType::PlusEv1Sl0),
    ("PlusEV1SL1", CardType::PlusEv1Sl1),
    ("PlusEV2SL3", CardType::PlusEv2Sl3),
    ("PlusEV2SL0", CardType::PlusEv2Sl0),
    ("PlusEV2SL1", CardType::PlusEv2Sl1),
    ("UltralightNano_40", CardType::UltraLightNano40),
    ("UltralightNano_48", CardType::UltraLightNano48),
    ("DESFireLight", CardType::DesFireLight),
    ("NTAG424DNA", CardType::Ntag424Dna),
    ("NTAG424DNATagTamper", CardType::Ntag424DnaTagTamper),
    ("NTAG223DNA", CardType::Ntag223Dna),
    ("NTAG223DNAStatusDetect", CardType::Ntag223DnaStatusDetect),
    ("NTAG224DNA", CardType::Ntag224Dna),
    ("NTAG224DNAStatusDetect", CardType::Ntag224DnaStatusDetect),
    ("MIFAREUltralightAES", CardType::MifareUltralightAes),
];

impl CardType {
    /// The `com.nxp.nfclib.CardType` constant this variant is.
    pub fn java_name(&self) -> Option<&'static str> {
        CARD_TYPES.iter().find(|(_, t)| t == self).map(|(n, _)| *n)
    }

    /// The DESFire families whose interfaces extend `IDESFireEV1`, and so can be driven by
    /// [`desfire::Ev1`].
    ///
    /// `DESFireLight` and the NTAG DNA parts are deliberately not here: `IDESFireLight` and
    /// `INTAG424DNA` do not extend `IDESFireEV1`, so the application and key methods used
    /// below are not on their interfaces and would fail in the Java layer. Talking to those
    /// needs wrappers of their own.
    fn desfire_interface(&self) -> Option<(&'static str, &'static str)> {
        match self {
            CardType::DesFireEv1 => Some((
                "getDESFire",
                "(Lcom/nxp/nfclib/CustomModules;)Lcom/nxp/nfclib/desfire/IDESFireEV1;",
            )),
            CardType::DesFireEv2 => Some((
                "getDESFireEV2",
                "(Lcom/nxp/nfclib/CustomModules;)Lcom/nxp/nfclib/desfire/IDESFireEV2;",
            )),
            CardType::DesFireEv3 => Some((
                "getDESFireEV3",
                "(Lcom/nxp/nfclib/CustomModules;)Lcom/nxp/nfclib/desfire/IDESFireEV3;",
            )),
            CardType::DesFireEv3C => Some((
                "getDESFireEV3C",
                "(Lcom/nxp/nfclib/CustomModules;)Lcom/nxp/nfclib/desfire/IDESFireEV3C;",
            )),
            _ => None,
        }
    }
}

impl From<&str> for CardType {
    /// Map a `com.nxp.nfclib.CardType` constant name.
    ///
    /// Exact match: the Java names differ from the Rust ones in case and spelling
    /// (`MIFAREClassic`, `NTag213F`, `PlusEV1SL0`), and matching them case insensitively
    /// would quietly conflate families with different key schemes.
    fn from(value: &str) -> Self {
        CARD_TYPES
            .iter()
            .find(|(name, _)| *name == value)
            .map(|(_, t)| *t)
            .unwrap_or(CardType::Unknown)
    }
}

impl CardType {
    pub fn process(
        &self,
        env: &mut jni::JNIEnv,
        lib: &mut NxpNfcLib,
    ) -> Result<CardInstance, io::Error> {
        match self.desfire_interface() {
            Some((method, signature)) => {
                let cm = lib.get_custom_modules(env)?;
                let factory = DesfireFactory::get_instance(env)?;
                let card = factory.get_desfire(env, cm, method, signature)?;
                Ok(card.into())
            }
            None => Err(io::Error::other(format!(
                "{} is not supported by this application yet",
                self.java_name().unwrap_or("an unknown card")
            ))),
        }
    }
}

impl NxpNfcLib {
    /// Call registerActivity with the original context and the specified keys
    /// key is the online key
    /// keyo is the offline key
    pub fn register_activity(
        &self,
        java: &mut Java,
        key: &str,
        keyo: &str,
    ) -> Result<(), io::Error> {
        java.use_env(|env, context| {
            let context2 = unsafe { jni::objects::JObject::from_raw(context.as_raw()) };
            let arg = key.new_jobject(env).map_err(|e| jerr(env, e))?;
            let arg2 = keyo.new_jobject(env).map_err(|e| jerr(env, e))?;
            env.call_method(
                self.inner.as_obj(),
                "registerActivity",
                "(Landroid/app/Activity;Ljava/lang/String;Ljava/lang/String;)V",
                &[(&context2).into(), (&arg).into(), (&arg2).into()],
            )
            .map_err(|e| jerr(env, e))?;
            Ok(())
        })
    }

    /// Get custom modules
    pub fn get_custom_modules<'a>(&self, env: &'a mut jni::JNIEnv) -> Result<GlobalRef, io::Error> {
        let ver = env
            .call_method(
                self.inner.as_obj(),
                "getCustomModules",
                "()Lcom/nxp/nfclib/CustomModules;",
                &[],
            )
            .get_object(env)
            .map_err(|e| jerr(env, e))?;
        let ver = env.new_global_ref(&ver).map_err(|e| jerr(env, e))?;
        Ok(ver)
    }

    pub fn get_card_type_from_tag(
        &mut self,
        env: &mut jni::JNIEnv,
        tag: jni::objects::JObject,
    ) -> Result<CardType, io::Error> {
        let _context = get_context()?;
        let ct = env
            .call_method(
                self.inner.as_obj(),
                "getCardType",
                "(Landroid/nfc/Tag;)Lcom/nxp/nfclib/CardType;",
                &[(&tag).into()],
            )
            .get_object(env)
            .map_err(|e| jerr(env, e))?;
        let ver = env
            .call_method(ct, "name", "()Ljava/lang/String;", &[])
            .map_err(|e| jerr(env, e))?;
        let ver = ver.l().map_err(|e| jerr(env, e))?;
        let ver = ver.get_string(env).map_err(|e| jerr(env, e))?;
        let card_type: CardType = ver.as_str().into();
        log::debug!("detected card type {:?}", card_type);
        Ok(card_type)
    }

    pub fn get_card_type(
        &mut self,
        env: &mut jni::JNIEnv,
        intent: jni::objects::JObject,
    ) -> Result<CardType, io::Error> {
        let ct = env
            .call_method(
                self.inner.as_obj(),
                "getCardType",
                "(Landroid/content/Intent;)Lcom/nxp/nfclib/CardType;",
                &[(&intent).into()],
            )
            .get_object(env)
            .map_err(|e| jerr(env, e))?;
        let ver = env
            .call_method(ct, "name", "()Ljava/lang/String;", &[])
            .map_err(|e| jerr(env, e))?;
        let ver = ver.l().map_err(|e| jerr(env, e))?;
        let ver = ver.get_string(env).map_err(|e| jerr(env, e))?;
        let card_type: CardType = ver.as_str().into();
        log::debug!("detected card type {:?}", card_type);
        Ok(card_type)
    }
}

pub struct DesfireFactory {
    inner: GlobalRef,
}

impl DesfireFactory {
    pub fn get_instance(env: &mut jni::JNIEnv) -> Result<Self, io::Error> {
        let context = get_context()?;
        let class = get_class(env, context, "com/nxp/nfclib/desfire/DESFireFactory")?;
        let ver = env
            .call_static_method(
                class,
                "getInstance",
                "()Lcom/nxp/nfclib/desfire/DESFireFactory;",
                &[],
            )
            .get_object(env)
            .map_err(|e| jerr(env, e))?;
        let ver = env.new_global_ref(&ver).map_err(|e| jerr(env, e))?;
        Ok(Self { inner: ver })
    }

    /// Ask the factory for one of the DESFire families.
    ///
    /// The EV1, EV2, EV3 and EV3C interfaces all derive from `IDESFireEV1`, so the same
    /// wrapper drives them; only the factory method and its return descriptor differ.
    pub fn get_desfire(
        &self,
        env: &mut jni::JNIEnv,
        cm: GlobalRef,
        method: &str,
        signature: &str,
    ) -> Result<desfire::Ev1, io::Error> {
        let ver = env
            .call_method(self.inner.as_obj(), method, signature, &[(&cm).into()])
            .get_object(env)
            .map_err(|e| jerr(env, e))?;
        Ok(desfire::Ev1::new(
            env.new_global_ref(&ver).map_err(|e| jerr(env, e))?,
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The client must know every name the shipped library can hand back. A family that
    /// falls through to `Unknown` reads to the holder as "unsupported card".
    #[test]
    fn every_library_name_maps_to_a_type() {
        assert_eq!(CARD_TYPES.len(), 61);
        for (name, expected) in CARD_TYPES {
            let got: CardType = name.into();
            assert_eq!(got, expected, "{name} mapped wrong");
        }
        assert_eq!(CardType::from("not a card"), CardType::Unknown);
        assert_eq!(CardType::from("desfireEV1"), CardType::Unknown);
    }

    #[test]
    fn the_mapping_round_trips() {
        for (name, card) in CARD_TYPES {
            assert_eq!(card.java_name(), Some(name), "{name} has no reverse");
        }
    }

    #[test]
    fn only_the_desfire_families_use_the_ev1_interface() {
        for card in [
            CardType::DesFireEv1,
            CardType::DesFireEv2,
            CardType::DesFireEv3,
            CardType::DesFireEv3C,
        ] {
            assert!(
                card.desfire_interface().is_some(),
                "{card:?} cannot be read"
            );
        }
        // Verified against classes.jar: these do not extend IDESFireEV1.
        for card in [
            CardType::DesFireLight,
            CardType::Ntag424Dna,
            CardType::MifareClassic,
            CardType::Unknown,
        ] {
            assert!(card.desfire_interface().is_none(), "{card:?} claims EV1");
        }
    }

    /// The serial comes from a response body. It used to be sliced two characters at a
    /// time, which panicked on odd input.
    #[test]
    fn decode_hex_survives_server_input() {
        assert_eq!(decode_hex("00ff10").unwrap(), vec![0x00, 0xff, 0x10]);
        assert_eq!(decode_hex("").unwrap(), Vec::<u8>::new());
        assert_eq!(decode_hex("abc"), Err(HexError::OddLength));
        assert_eq!(decode_hex("gg"), Err(HexError::Invalid('g')));
        assert_eq!(decode_hex("a€"), Err(HexError::Invalid('â')));
        assert_eq!(decode_hex("a\n"), Err(HexError::Invalid('\n')));
    }

    #[test]
    fn hex_round_trips() {
        let bytes = [0u8, 1, 127, 128, 255];
        assert_eq!(decode_hex(&encode_hex(&bytes)).unwrap(), bytes.to_vec());
    }
}
