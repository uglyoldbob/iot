use std::sync::{Arc, Mutex};

use eframe::{egui, NativeOptions};

mod android_nfc;
use android_nfc::*;

use jni_min_helper::*;
use zeroize::Zeroizing;

/// The api key for nxpnfclib
const NFC_KEY: &str = include_str!("../nfc_key.txt");
/// The offline api key for nxpnfclib
const NFC_KEY_OFFLINE: &str = include_str!("../nfc_key_offline.txt");

pub enum NfcCardCommand {
    BasicInfo,
}

pub enum NfcCardResponse {
    BasicInfo {
        applications: Vec<Vec<u8>>,
    },
    /// A card operation did not complete. The text is for the holder, not only for logcat.
    Failed {
        message: String,
    },
}

lazy_static::lazy_static! {
    static ref NFC_CARD_COMMAND : Arc<Mutex<Option<std::sync::mpsc::Receiver<NfcCardCommand>>>> = Arc::new(Mutex::new(None));
    static ref NFC_CARD_RESPONSE: Arc<Mutex<Option<std::sync::mpsc::Sender<NfcCardResponse>>>> = Arc::new(Mutex::new(None));
}

const CONFIGURATION_FILE: &str = "config.toml";

/// Lock a static, tolerating a poisoned mutex.
fn lock<T>(m: &Arc<Mutex<T>>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

#[allow(non_snake_case)]
#[no_mangle]
pub extern "C" fn Java_com_uglyoldbob_RustIotNfc_RegisterActivity_nativeDoCustomization(
    mut env: jni::JNIEnv,
    _: jni::objects::JClass,
    jurl: jni::objects::JString,
) {
    let url: String = match env.get_string(&jurl) {
        Ok(s) => s.into(),
        Err(e) => {
            log::error!("the registration intent did not carry a readable url: {e}");
            return;
        }
    };
    android_nfc::start_registration(url);
}

/// Called from Java when a tag comes into range.
///
/// Everything is wrapped so no panic can cross back into the JVM: this runs during a tap,
/// and a panic here used to take the application down with the card half read.
#[allow(non_snake_case)]
#[no_mangle]
pub extern "C" fn Java_com_uglyoldbob_RustIotNfc_ModdedActivity_notifyOnTag(
    mut env: jni::JNIEnv,
    _this: jni::objects::JObject,
    _ma: jni::objects::JObject,
    tag: jni::objects::JObject,
) {
    let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| on_tag(&mut env, tag)));
    match result {
        Ok(Ok(())) => {}
        Ok(Err(e)) => {
            log::warn!("the card could not be read: {e}");
            report_card_failure(format!("The card could not be read: {e}"));
        }
        Err(_) => {
            log::error!("the card handler hit a bug and was stopped");
            report_card_failure(
                "Something went wrong reading the card. Try again, and if it keeps happening \
                 report it with the card's serial."
                    .to_string(),
            );
        }
    }
}

/// Report a card failure to the UI so the holder sees why nothing happened.
fn report_card_failure(message: String) {
    let r = lock(&NFC_CARD_RESPONSE);
    if let Some(r) = r.as_ref() {
        let _ = r.send(NfcCardResponse::Failed { message });
    }
}

fn on_tag(env: &mut jni::JNIEnv, tag: jni::objects::JObject) -> Result<(), std::io::Error> {
    let mut m = lock(&NxpNfcInstance);
    let Some(i) = m.as_mut() else {
        return Err(std::io::Error::other("the card library is not ready yet"));
    };
    let card_type = i.get_card_type_from_tag(env, tag)?;
    log::info!("a card came into range");
    let card = card_type.process(env, i)?;

    let cmd = {
        let mut q = lock(&NFC_CARD_COMMAND);
        q.as_mut().and_then(|q| q.try_recv().ok())
    };
    let Some(cmd) = cmd else {
        // The tag arrived with nobody asking for anything; that is not a failure.
        return Ok(());
    };
    match cmd {
        NfcCardCommand::BasicInfo => {
            // Listing a DESFire application's contents is only meaningful once the card has
            // authenticated us, and the authority has no way to hand a phone the application
            // key yet: see "Per-card key material" in the roadmap. The prototype filled that
            // gap with the all-zero factory key, which is not authentication.
            let credentials: Option<CardCredentials> = None;
            let outcome = match credentials {
                None => Err(std::io::Error::other(
                    "this card's application key is not available on the phone yet, so it \
                     cannot be read",
                )),
                Some(creds) => read_card(env, &card, &creds),
            };
            let response = match outcome {
                Ok(applications) => NfcCardResponse::BasicInfo { applications },
                Err(e) => NfcCardResponse::Failed {
                    message: format!("{e}"),
                },
            };
            let r = lock(&NFC_CARD_RESPONSE);
            if let Some(r) = r.as_ref() {
                let _ = r.send(response);
            }
            Ok(())
        }
    }
}

/// Select an application, authenticate to its key slot, and list what is on the card.
///
/// A failed authentication is terminal: the old code logged it and listed applications
/// anyway, so a card that refused the key still produced output that looked like a reading.
fn read_card(
    env: &mut jni::JNIEnv,
    card: &CardInstance,
    creds: &CardCredentials,
) -> Result<Vec<Vec<u8>>, std::io::Error> {
    card.select_application(env, Some(&creds.aid))?;
    card.authenticate(
        env,
        creds.auth,
        creds.key_type,
        creds.slot,
        creds.key.as_slice(),
    )?;
    card.list_applications(env)
}

#[cfg(target_os = "android")]
use egui_winit::winit;
#[cfg(target_os = "android")]
#[no_mangle]
fn android_main(app: winit::platform::android::activity::AndroidApp) {
    use eframe::Renderer;

    if cfg!(debug_assertions) {
        // A backtrace is for a developer machine. On a fleet device it puts paths and
        // internals into logcat, which is read by anything with adb.
        std::env::set_var("RUST_BACKTRACE", "full");
    }
    let filter = if cfg!(debug_assertions) {
        log::LevelFilter::Info
    } else {
        log::LevelFilter::Warn
    };
    android_logger::init_once(android_logger::Config::default().with_max_level(filter));

    let chan_1 = std::sync::mpsc::channel();
    {
        let mut q = lock(&NFC_CARD_COMMAND);
        q.replace(chan_1.1);
    }

    let chan_2 = std::sync::mpsc::channel();
    {
        let mut r = lock(&NFC_CARD_RESPONSE);
        r.replace(chan_2.0);
    }

    let nfc = TapLinx::make_new(&app);

    let options = NativeOptions {
        android_app: Some(app),
        renderer: Renderer::Wgpu,
        ..Default::default()
    };
    match DemoApp::run(options, nfc, chan_1.0, chan_2.1) {
        Ok(()) => log::info!("the application exited"),
        Err(e) => log::error!("the application could not start: {e}"),
    }
}

#[derive(Debug)]
pub enum AppConfigError {
    NotLoaded,
    /// The configuration file could not be read as this app's settings.
    Corrupt(std::path::PathBuf),
    UnableToCreate,
}

/// A device private key sealed by the Android Keystore.
///
/// `cert_keypair` is the field the prototype wrote, and it held the PKCS#8 document in the
/// clear. It stays in the structure so an existing installation can be migrated on load -
/// the key material is already on that device and losing it would mean re-registration - and
/// it is cleared as part of that migration.
#[derive(Default, Debug, serde::Serialize, serde::Deserialize)]
pub struct AppConfig {
    /// The csr for registration
    pub csr_der: Option<String>,
    /// The keypair for the certificate. Plaintext, and only read to move it into
    /// [`Self::device_key`].
    pub cert_keypair: Option<Vec<u8>>,
    /// The keypair for the certificate, sealed by a key this app cannot export.
    #[serde(default)]
    pub device_key: Option<android_nfc::keystore::Wrapped>,
    /// The serial number of the certificate
    cert_serial: Option<Vec<u8>>,
    /// The der format of x509_cert::Certificate
    certificate: Option<String>,
    /// The url to use for the server
    server_url: Option<String>,
}

impl AppConfig {
    pub fn get_cert(&self) -> Option<x509_cert::Certificate> {
        self.certificate.as_ref().and_then(|c| {
            let (_label, der) = pem_rfc7468::decode_vec(c.as_bytes()).ok()?;
            use x509_cert::der::Decode;
            x509_cert::Certificate::from_der(&der).ok()
        })
    }

    /// The certificate and private key together, as the PEM a TLS identity is built from.
    ///
    /// The key is zeroized when the returned value is dropped.
    fn identity_pem(&self, key_der: &[u8]) -> Result<Zeroizing<Vec<u8>>, String> {
        use pkcs8::der::Decode;
        let cert = self
            .certificate
            .as_ref()
            .ok_or("no certificate installed")?;
        let key_pem = pkcs8::der::Document::from_der(key_der)
            .map_err(|e| format!("the device key could not be read: {e}"))?
            .to_pem("PRIVATE KEY", pkcs8::der::pem::LineEnding::CRLF)
            .map_err(|e| format!("the device key could not be encoded: {e}"))?;
        let mut combined = String::new();
        combined.push_str(cert);
        combined.push_str(&key_pem);
        Ok(Zeroizing::new(combined.into_bytes()))
    }
}

pub struct DemoApp {
    local_storage: Option<std::path::PathBuf>,
    pub settings: Result<AppConfig, AppConfigError>,
    pub nfc: TapLinx,
    /// The authorities the holder of this device has agreed to trust.
    pub provisioning: android_nfc::provisioning::Provisioning,
    /// An authority being typed in on the main screen, before it is checked or saved.
    draft: android_nfc::provisioning::Draft,
    /// A host the holder has asked to enrol against by hand, with the deep link's job done by
    /// the keyboard instead of a QR code.
    enrol_host: String,
    /// Jobs handed to the network thread.
    pub job_results_send: std::sync::mpsc::Sender<android_nfc::JobResult>,
    /// Outcomes waiting to be drawn.
    pub job_results: std::sync::mpsc::Receiver<android_nfc::JobResult>,
    /// One line messages about what just happened, shown until the next screen change.
    notes: Vec<String>,
    send: std::sync::mpsc::Sender<NfcCardCommand>,
    resp: std::sync::mpsc::Receiver<NfcCardResponse>,
    waiting_nfc_response: bool,
    nfc_response: Option<NfcCardResponse>,
    /// Why the card library could not be started, if it could not.
    startup_error: Option<String>,
}

impl DemoApp {
    pub fn run(
        options: NativeOptions,
        nfc: TapLinx,
        send: std::sync::mpsc::Sender<NfcCardCommand>,
        resp: std::sync::mpsc::Receiver<NfcCardResponse>,
    ) -> Result<(), eframe::Error> {
        eframe::run_native(
            "rust-iot-nfc",
            options.clone(),
            Box::new(|_cc| Ok(Box::<DemoApp>::new(DemoApp::new(options, nfc, send, resp)))),
        )
    }

    /// Unwrap the device private key, for the calls that have to prove who this device is.
    ///
    /// The Keystore operation is local to the device, so it runs here rather than on the
    /// network thread; everything that talks to the authority does not.
    pub fn device_key_der(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let settings = self
            .settings
            .as_ref()
            .map_err(|_| "the app could not read its own settings".to_string())?;
        let wrapped = settings
            .device_key
            .as_ref()
            .ok_or("this device has no private key yet")?;
        self.nfc
            .unwrap_device_key(wrapped)
            .map_err(|e| format!("the device key could not be opened: {e}"))
    }

    /// The installed certificate plus the device key, ready for a TLS identity.
    pub fn identity_pem(&self) -> Result<Zeroizing<Vec<u8>>, String> {
        let settings = self
            .settings
            .as_ref()
            .map_err(|_| "the app could not read its own settings".to_string())?;
        let key = self.device_key_der()?;
        settings.identity_pem(key.as_slice())
    }

    /// Say something to the holder. Replaces the previous notes rather than accumulating.
    pub fn note<S: Into<String>>(&mut self, message: S) {
        let message = message.into();
        log::info!("reporting to the holder: {message}");
        self.notes.clear();
        self.notes.push(message);
    }

    pub fn save_settings(&mut self) {
        if let Err(e) = self.save_config() {
            log::error!("unable to save the settings: {e}");
            self.note("The change could not be saved to this device.");
        }
    }

    fn save_config(&self) -> Result<(), std::io::Error> {
        if let Some(p) = &self.local_storage {
            if let Ok(settings) = &self.settings {
                let mut config = p.clone();
                config.push(CONFIGURATION_FILE);
                let encoded = toml::to_string_pretty(settings)
                    .map_err(|e| {
                        std::io::Error::other(format!("settings could not be encoded: {e}"))
                    })?
                    .into_bytes();
                let mut f = std::fs::File::create(&config)?;
                use std::io::Write;
                match f.write_all(&encoded) {
                    Ok(_l) => Ok(()),
                    Err(e) => {
                        log::error!("Unable to save config file: {:?}", e);
                        Err(e)
                    }
                }
            } else {
                Err(std::io::Error::other("No valid local settings"))
            }
        } else {
            Err(std::io::Error::other("No local storage"))
        }
    }

    /// Read the configuration, rebuilding it when it cannot be understood.
    ///
    /// The file is the app's own state, and the old behaviour was to `unwrap()` the UTF-8
    /// conversion of it: one corrupt byte made every later launch crash. A file that cannot
    /// be read is moved aside under a `.corrupt` name - so it can still be looked at, and so
    /// the key inside it is not silently destroyed - and a fresh one is written.
    fn load_config(&mut self) {
        let Some(p) = self.local_storage.clone() else {
            log::error!("NO LOCAL SETTINGS DIR?");
            self.settings = Err(AppConfigError::NotLoaded);
            return;
        };
        let mut config = p;
        config.push(CONFIGURATION_FILE);

        let fresh = || -> Result<AppConfig, AppConfigError> {
            let settings = AppConfig::default();
            let encoded = toml::to_string_pretty(&settings)
                .map_err(|_| AppConfigError::UnableToCreate)?
                .into_bytes();
            match std::fs::File::create(&config) {
                Ok(mut f) => {
                    use std::io::Write;
                    match f.write_all(&encoded) {
                        Ok(_l) => Ok(settings),
                        Err(e) => {
                            log::error!("Unable to create config file: {:?}", e);
                            Err(AppConfigError::UnableToCreate)
                        }
                    }
                }
                Err(e) => {
                    log::error!("Unable to create config file: {:?}", e);
                    Err(AppConfigError::UnableToCreate)
                }
            }
        };

        if !std::fs::exists(&config).unwrap_or(false) {
            self.settings = fresh();
            return;
        }

        let read = match std::fs::read(&config) {
            Ok(a) => a,
            Err(e) => {
                log::error!("the settings file could not be read: {e}");
                self.settings = Err(AppConfigError::Corrupt(config.clone()));
                return;
            }
        };
        let parsed = std::str::from_utf8(&read)
            .ok()
            .and_then(|s| toml::from_str::<AppConfig>(s).ok());
        self.settings = match parsed {
            Some(settings) => {
                let mut settings = settings;
                // Migrate a key written in the clear by an older version of this app.
                if settings.device_key.is_none() {
                    if let Some(plaintext) = settings.cert_keypair.take() {
                        match self.nfc.wrap_device_key(&plaintext) {
                            Ok(wrapped) => {
                                settings.device_key.replace(wrapped);
                                log::info!("moved the device key into the android keystore");
                                self.settings = Ok(settings);
                                self.save_settings();
                                return;
                            }
                            Err(e) => {
                                // The plaintext key stays where it is rather than being
                                // dropped: losing it would cost a re-enrolment, and the
                                // failure to seal it is reported instead.
                                log::error!("could not move the device key into the keystore: {e}");
                                settings.cert_keypair.replace(plaintext);
                            }
                        }
                    }
                }
                Ok(settings)
            }
            None => {
                let aside = config.with_extension("corrupt");
                match std::fs::rename(&config, &aside) {
                    Ok(()) => {
                        log::error!("the settings file was unreadable and has been set aside");
                        let rebuilt = fresh();
                        self.settings = rebuilt;
                        Err(AppConfigError::Corrupt(aside))
                    }
                    Err(e) => {
                        log::error!("the unreadable settings file could not be set aside: {e}");
                        Err(AppConfigError::Corrupt(config.clone()))
                    }
                }
            }
        };
    }

    fn new(
        options: NativeOptions,
        nfc: TapLinx,
        send: std::sync::mpsc::Sender<NfcCardCommand>,
        resp: std::sync::mpsc::Receiver<NfcCardResponse>,
    ) -> Self {
        let (job_results_send, job_results) = std::sync::mpsc::channel();
        let local_storage = options
            .android_app
            .as_ref()
            .and_then(|a| a.internal_data_path());
        let mut s = Self {
            provisioning: android_nfc::provisioning::Provisioning::load(local_storage.clone()),
            draft: android_nfc::provisioning::Draft::default(),
            enrol_host: String::new(),
            local_storage,
            settings: Err(AppConfigError::NotLoaded),
            nfc,
            job_results_send,
            job_results,
            notes: Vec::new(),
            send,
            resp,
            waiting_nfc_response: false,
            nfc_response: None,
            startup_error: None,
        };
        s.load_config();
        // A failure here leaves the app usable enough to say what is wrong, rather than
        // panicking on the way to the screen that would have explained it.
        if let Err(e) = s.nfc.load_instance() {
            log::error!("the card library could not be started: {e}");
            s.startup_error = Some(format!("The card library could not be started: {e}"));
        } else if let Err(e) = s.nfc.register_activity(NFC_KEY, NFC_KEY_OFFLINE) {
            log::error!("the card library refused to register this activity: {e}");
            s.startup_error = Some(format!(
                "The card library did not accept this installation's registration key: {e}"
            ));
        }
        match s.provisioning.problem() {
            Some(problem) => log::warn!("this device cannot consult its approvals: {problem}"),
            None if s.provisioning.is_empty() => {
                log::info!("this device has not been told to trust any authority yet")
            }
            None => log::info!(
                "this device trusts: {}",
                s.provisioning
                    .authorities()
                    .iter()
                    .map(|a| a.host.as_str())
                    .collect::<Vec<_>>()
                    .join(", ")
            ),
        }
        s
    }
}

impl DemoApp {
    /// Get the minimum size for ui elements
    pub fn min_size(ui: &egui::Ui) -> egui::Vec2 {
        let m = ui.pixels_per_point();
        egui::vec2(10.0 * m, 10.0 * m)
    }

    /// Get the font size
    pub fn font_size() -> f32 {
        24.0
    }
}

impl eframe::App for DemoApp {
    /// One screen at a time, saying what to do and then whether it worked.
    ///
    /// This used to print `Size 1: {pixels_per_point}`, the TapLinx version, a `{applications:x?}`
    /// dump and the whole CSR as hex, which is the developer's view of the internals rather
    /// than the holder's view of a task. Diagnostics are still available, folded away.
    fn update(&mut self, ctx: &egui::Context, _frame: &mut eframe::Frame) {
        ctx.request_repaint_after(std::time::Duration::from_millis(50));
        egui::CentralPanel::default().show(ctx, |ui| {
            ui.heading(egui::RichText::new("Rust IoT NFC").size(Self::font_size()));
            ui.add_space(Self::min_size(ui).y);
            egui::ScrollArea::vertical().show(ui, |ui| {
                if let Ok(resp) = self.resp.try_recv() {
                    self.waiting_nfc_response = false;
                    self.nfc_response.replace(resp);
                }

                if let Some(error) = &self.startup_error {
                    ui.colored_label(android_nfc::error_colour(), error.clone());
                }

                let notes = self.notes.clone();
                for note in notes {
                    ui.label(note);
                }

                if android_nfc::handle_register(self, ui) {
                    // Registration is in progress; it owns the screen.
                } else {
                    self.main_screen(ui);
                }
                self.diagnostics(ui);
            });
        });
    }
}

impl DemoApp {
    /// The authorities this device trusts, and the two ways the holder changes that list.
    ///
    /// Trust belongs to the holder, so it is the holder's screen: what is trusted, what it was
    /// approved as, and how to take it away again. An approval made here is exactly what a
    /// registration deep link is checked against, so a device can be set up from this screen
    /// alone, with no QR code and no build made for the authority.
    fn trust_section(&mut self, ui: &mut egui::Ui) {
        ui.collapsing("Trusted authorities", |ui| {
            if self.provisioning.is_empty() {
                ui.label(
                    "No certificate authority is trusted on this device yet, so it cannot \
                     enrol with one.",
                );
            }
            let mut remove: Option<String> = None;
            for authority in self.provisioning.authorities() {
                ui.separator();
                ui.label(egui::RichText::new(authority.host.clone()).strong());
                if !authority.label.is_empty() {
                    ui.label(authority.label.clone());
                }
                if authority.fingerprint.is_empty() {
                    ui.label(
                        "Checked against the certificate authorities this phone already trusts.",
                    );
                } else {
                    ui.label(format!("Fingerprint: {}", authority.fingerprint));
                }
                if ui.button("Remove").clicked() {
                    remove = Some(authority.host.clone());
                }
            }
            // Applied once the loop above has stopped borrowing the list.
            if let Some(host) = remove {
                match self.provisioning.revoke(&host) {
                    Ok(()) => {
                        log::info!("{host} is no longer trusted");
                        self.note(format!("{host} is no longer trusted."));
                    }
                    Err(e) => {
                        log::error!("unable to withdraw trust from {host}: {e}");
                        self.note(format!("The change could not be saved: {e}"));
                    }
                }
            }
            if !self.provisioning.is_empty() {
                ui.label(
                    "If an authority has replaced the certificate recorded here, remove it and \
                     approve the one it uses now.",
                );
            }
            ui.separator();
            ui.label("Add an authority by hand");
            ui.label(
                "Use this when the operator gives you their certificate: the decision then \
                 belongs to you and to nothing on the network, and it survives the authority \
                 replacing certificates below that one.",
            );
            ui.horizontal(|ui| {
                ui.label("Host");
                ui.text_edit_singleline(&mut self.draft.host);
            });
            ui.add(
                egui::TextEdit::multiline(&mut self.draft.pem)
                    .hint_text("-----BEGIN CERTIFICATE-----")
                    .desired_rows(3)
                    .desired_width(f32::INFINITY),
            );
            if ui.button("Trust this certificate").clicked() {
                match self.draft.build() {
                    Ok(authority) => {
                        let host = authority.host.clone();
                        match self.provisioning.grant(authority) {
                            Ok(()) => {
                                log::info!("the holder added {host} by hand");
                                self.draft = Default::default();
                                self.note(format!("{host} is trusted."));
                            }
                            Err(e) => {
                                log::error!("unable to record {host}: {e}");
                                self.note(format!("{host} could not be saved: {e}"));
                            }
                        }
                    }
                    Err(e) => self.note(e),
                }
            }
        });
    }

    /// Enrolment started from the keyboard, for an authority reached by name rather than by
    /// deep link.
    ///
    /// It joins the flow the QR code enters, so the same question is asked about a host this
    /// device does not trust yet and the same confirmation has to be answered before anything
    /// is stored.
    fn enrol_by_host(&mut self, ui: &mut egui::Ui) {
        ui.horizontal(|ui| {
            ui.label("Enrol with");
            ui.text_edit_singleline(&mut self.enrol_host);
            if ui.button("Start").clicked() {
                let entered = self.enrol_host.clone();
                match android_nfc::provisioning::issuer_host(&entered) {
                    Some(host) => {
                        self.enrol_host.clear();
                        // Queued as a link rather than acted on here, so that a host typed on
                        // this screen and one scanned as a QR code are trusted or questioned by
                        // exactly the same code.
                        *lock(&android_nfc::RegisterData) =
                            Some(android_nfc::RegistrationStep::Pending(host));
                    }
                    None => self.note("That is not a host an authority can be reached at."),
                }
            }
        });
    }

    /// The screen a holder sees when nothing is in progress.
    fn main_screen(&mut self, ui: &mut egui::Ui) {
        let server = self
            .settings
            .as_ref()
            .ok()
            .and_then(|s| s.server_url.clone());
        let enrolled = self
            .settings
            .as_ref()
            .ok()
            .and_then(|s| s.certificate.clone())
            .is_some();

        ui.label(if enrolled {
            "This device holds a certificate from the authority."
        } else {
            "This device does not hold a certificate yet."
        });
        match &server {
            Some(server) => ui.label(format!("Authority: {server}")),
            None => ui.label("No authority is configured on this device."),
        };
        if let Some(problem) = self.provisioning.problem() {
            ui.colored_label(android_nfc::error_colour(), problem.to_string());
        }
        self.trust_section(ui);
        self.enrol_by_host(ui);
        ui.add_space(Self::min_size(ui).y);

        if ui.button("Read a card").clicked() {
            self.nfc_response = None;
            if self.send.send(NfcCardCommand::BasicInfo).is_ok() {
                self.waiting_nfc_response = true;
            } else {
                self.note("The card reader is not available.");
            }
        }
        // Registration normally arrives over the authority's deep link, but the holder still
        // needs a way back to what is installed after leaving that screen.
        if enrolled && server.is_some() {
            if ui.button("Enrolment and connection").clicked() {
                if let Some(server) = server.clone() {
                    *lock(&android_nfc::RegisterData) =
                        Some(android_nfc::RegistrationStep::CheckCertificate(server));
                }
            }
        }
        if self.waiting_nfc_response {
            ui.label("Hold the card against the back of the phone.");
        }
        match &self.nfc_response {
            Some(NfcCardResponse::BasicInfo { applications }) => {
                if applications.is_empty() {
                    ui.label("The card holds no applications.");
                } else {
                    ui.label(format!("Applications on the card: {}", applications.len()));
                    for aid in applications {
                        ui.label(format!("  {}", android_nfc::certificate::colon_hex(aid)));
                    }
                }
            }
            Some(NfcCardResponse::Failed { message }) => {
                ui.colored_label(android_nfc::error_colour(), message.clone());
            }
            None => {}
        }
    }

    /// The library version and similar, behind a header nobody has to open.
    fn diagnostics(&mut self, ui: &mut egui::Ui) {
        ui.add_space(Self::min_size(ui).y);
        ui.collapsing("Diagnostics", |ui| {
            let ver = self.nfc.get_version();
            match ver {
                Ok(ver) => ui.label(format!("Card library version: {ver}")),
                Err(_) => ui.label("Card library version: unavailable"),
            };
        });
    }
}
