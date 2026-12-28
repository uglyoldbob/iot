//! Code for the desfire applet

mod cards;
mod keytypes;
mod templates;

pub use keytypes::{card_key_length, is_legacy_key_type, CardKeyAuth, CardKeyType};

use std::collections::HashMap;

use rand::RngCore;
use zeroize::Zeroizing;

use crate::ca::{Ca, CertAttribute, DbEntry, DbError, DbValue};

use super::{AppletTable, AppletTableField, FieldType};

#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct Ev1 {
    table_name: String,
}

#[enum_dispatch::enum_dispatch]
trait FileTemplateTrait {
    /// Build the html form for modifying the data
    fn html_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        b: &mut html::root::builders::BodyBuilder,
        fbm: F,
    );
    /// Apply changes from the html form
    fn apply_form_data(&mut self, data: url_encoded_data::UrlEncodedData);
    /// Show the name of the template
    fn name(&self) -> &str;
    /// Generate the file
    fn generate(&self) -> FileGenerator;
}

#[derive(Default)]
struct CardApplication {
    aid: [u8; 3],
    name: String,
    key_ids: Vec<(u8, i64)>,
}

impl<'a> TryFrom<DbEntry<'a>> for CardApplication {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        // `aid` comes out of a Blob column. Indexing it directly panicked the whole CGI
        // process on a row shorter than three bytes, which a corrupt or hand-edited
        // database can easily be, so the length is checked instead.
        let aid: Vec<u8> = val.row_data.get(0)?;
        let Ok(aid): Result<[u8; 3], _> = aid.as_slice().try_into() else {
            service::log::error!(
                "A card_applications row holds a {} byte AID; DESFire AIDs are 3 bytes",
                aid.len()
            );
            return Err(DbError::Failed);
        };
        let key_ids_o: [Option<i64>; 15] = [
            val.row_data.get(2)?,
            val.row_data.get(3)?,
            val.row_data.get(4)?,
            val.row_data.get(5)?,
            val.row_data.get(6)?,
            val.row_data.get(7)?,
            val.row_data.get(8)?,
            val.row_data.get(9)?,
            val.row_data.get(10)?,
            val.row_data.get(11)?,
            val.row_data.get(12)?,
            val.row_data.get(13)?,
            val.row_data.get(14)?,
            val.row_data.get(15)?,
            val.row_data.get(16)?,
        ];
        let mut key_ids = Vec::new();
        for k in key_ids_o.iter().enumerate() {
            if let Some(k2) = k.1 {
                key_ids.push((k.0 as u8, *k2));
            }
        }
        Ok(Self {
            aid,
            name: val.row_data.get(1)?,
            key_ids,
        })
    }
}

struct ApplicationBuilder {
    id: i64,
    name: String,
    card_app_aid: Vec<u8>,
}

impl<'a> TryFrom<DbEntry<'a>> for ApplicationBuilder {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            id: val.row_data.get(0)?,
            name: val.row_data.get(1)?,
            card_app_aid: val.row_data.get(2)?,
        })
    }
}

struct ApplicationReference {
    id: i64,
    name: String,
    app: CardApplication,
    files: HashMap<u8, FileGenerator>,
}

struct ApplicationBuilderFile {
    id: i64,
    file_number: u8,
    file_template_id: i64,
}

impl<'a> TryFrom<DbEntry<'a>> for ApplicationBuilderFile {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            id: val.row_data.get(0)?,
            file_number: val.row_data.get(2)?,
            file_template_id: val.row_data.get(3)?,
        })
    }
}

impl ApplicationBuilder {
    async fn get_file_builders(
        &self,
        appletid: i64,
        app_builder_id: i64,
        ca: &mut Ca,
        ev1: &Ev1,
    ) -> Option<HashMap<u8, FileGenerator>> {
        let tablename = ca.get_applet_specific_table_name(appletid, "application_builder_files");
        let mut hm = HashMap::new();
        let abfs = ca
            .medium
            .query(
                &format!("SELECT * FROM {tablename} WHERE application_instance_id=?"),
                &[DbValue::int(app_builder_id)],
            )
            .await
            .ok()?;
        for abf in abfs {
            if let Ok(abf) = ApplicationBuilderFile::try_from(DbEntry::new(&abf)) {
                let ftid = abf.file_template_id;
                let ft_table_name = ca.get_applet_specific_table_name(appletid, "file_templates");
                if let Some(ftempd) = ev1
                    .retrieve_specific_file_template(&ca.medium, &ft_table_name, ftid)
                    .await
                {
                    if let Ok(ftemp) = toml::from_str(&ftempd.definition) {
                        let ftemp: FileTemplate = ftemp;
                        let a = ftemp.generate();
                        hm.insert(abf.file_number, a);
                    }
                }
            }
        }
        Some(hm)
    }
}

#[derive(Default)]
/// A key an application on a card may use.
///
/// `key` holds the value as it is stored, which is wrapped: see [`wrap_card_key`]. Recover it
/// with [`unwrap_card_key`] at the point of use rather than passing the wrapped bytes on.
///
/// # Invariant required before cards are actually written
///
/// A key row here is global: `card_applications` references it by slot number, and every card
/// programmed with that application receives the same bytes. There is no card identity table,
/// no per-card derivation and no version or rotation column. That is acceptable while nothing
/// writes cards, but it must not survive into personalization. With one shared secret per AID,
/// extracting a key from a single card (side channel, or the weaker ciphers older rows still
/// use) clones and impersonates every card in the fleet and every holder's credential, and the
/// only remedy is recalling them.
///
/// Before `FileGenerator::generate()` writes anything to a card, this needs:
///
/// * per card key material, either random per card and stored per card, or derived as
///   `KDF(master, application id || slot || card uid)` so the fleet secret never leaves the
///   authority;
/// * a key version column, so a compromised card can be re-keyed instead of recalled;
/// * shared keys kept only for genuinely shared reader infrastructure, and marked as such.
struct CardKey {
    id: i64,
    /// The key material, wrapped for storage. Never render or log this.
    key: Vec<u8>,
    auth: String,
    keytype: String,
    name: String,
}

impl<'a> TryFrom<DbEntry<'a>> for CardKey {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            id: val.row_data.get(0)?,
            key: val.row_data.get(1)?,
            auth: val.row_data.get(2)?,
            keytype: val.row_data.get(3)?,
            name: val.row_data.get(4)?,
        })
    }
}

/// The length in bytes a card key of the given type must have.
///
/// Lives in [`keytypes`], which is the shared statement of what a card key type is.
///
/// Single DES and two-key triple DES are deliberately absent even though DESFire hardware can
/// speak them.

/// The context the card key envelope is bound to.
///
/// The AEAD additional data is the applet specific table name, so a wrapped key cannot be
/// moved from one applet's rows to another's, or from one authority to a different one whose
/// table happens to carry the same name and secret.
fn card_key_context(app_table: &str) -> String {
    format!("card-keys:{app_table}")
}

/// Name of a file holding a secret used only to wrap card keys.
///
/// Without it the wrapping key is derived from the admin access password (see
/// [`card_key_secret`]), which means the value that authenticates an administrator is also
/// the value that protects every credential in the database. One guess would be both a
/// login and an unwrap. A dedicated secret separates them, so a leaked database is not also
/// a candidate admin password to attack offline, and rotating one does not rotate the other.
///
/// A file rather than the secret itself, for the reasons given in the readme: an environment
/// variable is readable through `/proc/<pid>/environ` by everything running as this uid and
/// gets copied into unit files and support bundles.
pub const CARD_KEY_SECRET_FILE_ENV: &str = "RUST_IOT_CARD_KEY_SECRET_FILE";

/// Set to a true value to refuse card key rows that were never wrapped.
///
/// [`unwrap_card_key`] has to keep accepting plaintext rows or an installation written
/// before wrapping existed loses its keys, and while it does, replacing a wrapped row with
/// a known plaintext is an accepted way to substitute a key - stripping the envelope
/// strips the integrity check. Once [`Ev1::migrate_legacy_card_keys`] has reported nothing
/// left to convert, this should be turned on and the fallback becomes an error.
pub const REQUIRE_WRAPPED_KEYS_ENV: &str = "RUST_IOT_DESFIRE_REQUIRE_WRAPPED_KEYS";

/// Whether unwrapping must refuse a row that carries no envelope.
pub fn require_wrapped_keys() -> bool {
    std::env::var(REQUIRE_WRAPPED_KEYS_ENV)
        .map(|v| {
            matches!(
                v.trim().to_ascii_lowercase().as_str(),
                "1" | "true" | "yes" | "on"
            )
        })
        .unwrap_or_default()
}

/// The secret used to wrap and unwrap card key material.
///
/// Either the dedicated secret named by [`CARD_KEY_SECRET_FILE_ENV`], or the admin access
/// password pushed through HKDF with its own domain string. The latter is not a second
/// secret, but it does mean the bytes that wrap the fleet are not the bytes an operator
/// types, so a key-checking oracle against stored keys is not directly an oracle against
/// the login, and the two cannot be confused by copy and paste.
pub fn card_key_secret(ca: &Ca) -> zeroize::Zeroizing<Vec<u8>> {
    if let Ok(path) = std::env::var(CARD_KEY_SECRET_FILE_ENV) {
        match std::fs::read(path.trim()) {
            Ok(bytes) => {
                let trimmed: Vec<u8> = bytes
                    .split(|b| *b == b'\n' || *b == b'\r')
                    .next()
                    .unwrap_or(&[])
                    .to_vec();
                if !trimmed.is_empty() {
                    return zeroize::Zeroizing::new(trimmed);
                }
                service::log::error!(
                    "{CARD_KEY_SECRET_FILE_ENV} names an empty file; falling back to the \
                     derived wrapping secret"
                );
            }
            Err(e) => {
                service::log::error!(
                    "{CARD_KEY_SECRET_FILE_ENV} could not be read ({e}); falling back to the \
                     derived wrapping secret"
                );
            }
        }
    }
    let mut out = vec![0u8; 32];
    cards::hkdf_sha256(
        ca.admin_access.as_bytes(),
        b"rust-iot:desfire:card-key-wrapping:v1",
        &[b"card-keys"],
        &mut out,
    )
    .expect("32 bytes is inside the HKDF limit");
    zeroize::Zeroizing::new(out)
}

/// Wrap card key material before it is written to the authority database.
///
/// `secret` comes from [`card_key_secret`], never from the database. Before this, key
/// material was stored as a plain blob, so anyone able to read the database file or restore
/// a backup held every issuer master and application key, which is the entire credential
/// set rather than one card.
///
/// Rows written before this change are plain bytes and stay readable, see
/// [`unwrap_card_key`].
fn wrap_card_key(secret: &[u8], app_table: &str, key: &[u8]) -> Vec<u8> {
    crate::tpm2::encrypt(key, secret, &card_key_context(app_table))
}

/// Recover card key material wrapped by [`wrap_card_key`].
///
/// A stored value without the envelope magic is returned unchanged while `require_wrapped`
/// is false, so an installation keeps working after wrapping was introduced. Anything that
/// does carry the magic is only handed back once it authenticates, so a tampered row or a
/// different authority is an error rather than a plausible looking but wrong key.
///
/// Nothing calls this yet. The admin pages list key names, types and access conditions and
/// deliberately never touch the material, and the code that would program a card does not
/// exist. It lives here so that storage is already wrapped when that path is written, rather
/// than leaving a plaintext column for it to read.
#[allow(dead_code)]
fn unwrap_card_key(
    secret: &[u8],
    app_table: &str,
    stored: &[u8],
    require_wrapped: bool,
) -> Result<Vec<u8>, ()> {
    if !crate::tpm2::is_encrypted(stored) {
        if require_wrapped {
            service::log::error!(
                "A stored card key carries no envelope and {REQUIRE_WRAPPED_KEYS_ENV} is set; \
                 refusing it rather than trusting an unwrapped row"
            );
            return Err(());
        }
        return Ok(stored.to_vec());
    }
    crate::tpm2::decrypt(stored.to_vec(), secret, &card_key_context(app_table)).map_err(|e| {
        service::log::error!("Failed to unwrap a stored card key: {e}");
    })
}

#[enum_dispatch::enum_dispatch(FileTemplateTrait)]
#[derive(strum::EnumIter, serde::Serialize, serde::Deserialize)]
enum FileTemplate {
    Counter(templates::Counter),
    Bitmap(templates::Bitmap),
}

/// A card key's wrapping policy, read from `card_key_policies`.
///
/// Deliberately a separate table rather than new columns on `card_keys`: applet tables are
/// created with `CREATE TABLE IF NOT EXISTS` on every start, so a new table appears on an
/// existing installation by itself, while a new column would need a migration and would be
/// missing from any row written before it was added.
impl<'a> TryFrom<DbEntry<'a>> for cards::KeyPolicy {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        let mode: String = val.row_data.get(1)?;
        Ok(Self {
            key_id: val.row_data.get(0)?,
            derivation: cards::KeyDerivation::from_stored(&mode),
            version: val.row_data.get(2)?,
        })
    }
}

/// A card this authority has issued.
///
/// Without this there is no identity to revoke: `card_applications` says which keys an
/// application uses, and nothing anywhere recorded which pieces of plastic hold them.
struct CardRecord {
    uid: Vec<u8>,
    name: String,
    status: cards::CardStatus,
    created: String,
    revoked: Option<String>,
}

impl<'a> TryFrom<DbEntry<'a>> for CardRecord {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        let status: String = val.row_data.get(2)?;
        let revoked: Option<String> = match val.row_data.get(4) {
            Ok(v) => Some(v),
            Err(_) => None,
        };
        Ok(Self {
            uid: val.row_data.get(0)?,
            name: val.row_data.get(1)?,
            status: cards::CardStatus::from_stored(&status),
            created: val.row_data.get(3)?,
            revoked,
        })
    }
}

struct FileTemplateEntry {
    id: i64,
    name: String,
    definition: String,
}

impl<'a> TryFrom<DbEntry<'a>> for FileTemplateEntry {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            id: val.row_data.get(0)?,
            name: val.row_data.get(1)?,
            definition: val.row_data.get(2)?,
        })
    }
}

#[enum_dispatch::enum_dispatch]
trait FileGeneratorTrait {
    /// Build the html form for modifying the data
    fn html_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        html: &mut html::root::builders::HtmlBuilder,
        fbm: F,
    );
    /// Apply changes from the html form
    fn apply_form_data(&mut self, data: url_encoded_data::UrlEncodedData);
    /// Generate the file
    fn generate(&self) -> File;
    /// User readable description
    fn description(&self) -> String;
}

#[enum_dispatch::enum_dispatch(FileGeneratorTrait)]
enum FileGenerator {
    Counter(templates::CounterGenerator),
    Bitmap(templates::BitmapGenerator),
}

enum File {}

/// Record a state-changing desfire action in the authority's audit trail.
///
/// Every other endpoint that alters an authority writes one of these, and an applet that
/// hands out credential key material while staying silent about it is the gap in the trail
/// an investigator finds last. The subject identifies the object acted on - a key name, a
/// card uid in hex - never the material itself.
async fn audit(
    ca: &Ca,
    s: &crate::utility::WebPageContext,
    action: &str,
    subject: Option<String>,
    result: &str,
) {
    let actor = crate::ca::caller_identity(s);
    ca.audit_record(s, &actor, action, subject.as_deref(), result)
        .await;
}

fn backlinks(
    b: &mut html::root::builders::BodyBuilder,
    appletid: i64,
    mut sget: HashMap<String, String>,
    s: &crate::utility::WebPageContext,
) {
    b.anchor(|ab| {
        ab.text("Back to applet home");
        match s.delivery {
            crate::main_config::PageDelivery::Cgi => {
                sget.remove_entry("applet_action");
                sget.remove_entry("step");
                sget.remove_entry("serial");
                sget.remove_entry("applet_data");
                let a = sget
                    .iter()
                    .map(|a| format!("{}={}", a.0, a.1))
                    .collect::<Vec<String>>()
                    .join("&");
                ab.href(format!("?{a}"));
            }
            crate::main_config::PageDelivery::DedicatedServer => {
                ab.href(format!("applet.rs?id={}", appletid));
            }
        };
        ab
    });
    b.line_break(|a| a);

    b.anchor(|ab| {
        ab.text("Back to main page");
        ab.href("?");
        ab
    });
}

impl Ev1 {
    const RESULTS_PER_PAGE: i64 = 10;

    async fn show_users_list(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        let page = if let Some(p) = s.get.get("page") {
            if let Ok(p) = p.parse::<i64>() {
                p
            } else {
                0
            }
        } else {
            0
        };
        let offset = page * Self::RESULTS_PER_PAGE;
        let mut user_list: Vec<crate::ca::CertificateInfo> = Vec::new();
        let mut user_count = ca
            .certificate_processing(Self::RESULTS_PER_PAGE, offset, |ci| {
                user_list.push(ci);
            })
            .await;
        let mut user_groups = Vec::new();

        for user in &user_list {
            let userid = user.id;
            let mut group_member = Vec::new();
            for group in ca.get_groups_for_applet_and_user(appletid, userid).await {
                group_member.push(group);
            }
            user_groups.push(group_member);
        }
        html.body(|b| {
            b.text("List of users");
            b.line_break(|a| a);
            for (index, c) in user_list.iter().enumerate() {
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
                b.anchor(|ab| {
                    ab.text("Modify this user");
                    match s.delivery {
                        crate::main_config::PageDelivery::Cgi => {
                            sget.insert("step".to_string(), 1.to_string());
                            sget.insert("serial".to_string(), serial.clone());
                            let a = sget
                                .iter()
                                .map(|a| format!("{}={}", a.0, a.1))
                                .collect::<Vec<String>>()
                                .join("&");
                            ab.href(format!("?{a}"));
                        }
                        crate::main_config::PageDelivery::DedicatedServer => {
                            ab.href(format!("applet.rs?id={}&action=manage_users&step=1&serial={}", appletid, serial));
                        }
                    };
                    ab
                });
                b.line_break(|lb| lb);
                crate::ca::do_show_revoked(b, c.revoked);
                b.text(format!(
                    "{:?}",
                    crate::ca::CertificateSearchable::try_from(&c.cert)
                ))
                .line_break(|a| a);
                if let Some(usergroups) = user_groups.get(index) {
                    b.text(format!("Groups are {}", usergroups.join(", ")));
                    b.line_break(|a|a);
                    for group in usergroups {
                        b.anchor(|ab| {
                            ab.text(format!("Remove from the {group} group"));
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert("applet_data".to_string(), group.to_string());
                                    sget.insert("step".to_string(), 3.to_string());
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!("applet.rs?id={}&action=manage_users&step=3&serial={}&applet_data={}", appletid, serial, group));
                                }
                            };
                            ab
                        });
                        b.line_break(|a|a);
                    }
                }
            }
            b.thematic_break(|a| a);
            if page > 0 {
                match s.delivery {
                    crate::main_config::PageDelivery::Cgi => {
                        sget.insert("page".to_string(), (page - 1).to_string());
                        let a = sget
                            .iter()
                            .map(|a| format!("{}={}", a.0, a.1))
                            .collect::<Vec<String>>()
                            .join("&");
                        b.anchor(|ab| {
                            ab.text("Prev page");
                            ab.href(format!("?{a}"));
                            ab
                        })
                        .line_break(|a| a);
                    }
                    crate::main_config::PageDelivery::DedicatedServer => {
                        b.anchor(|ab| {
                            ab.text("Prev page");
                            ab.href(format!("applet.rs?id={}&action=manage_users&page={}", appletid, page - 1));
                            ab
                        })
                        .line_break(|a| a);
                    }
                };
            }
            if ((page + 1) * Self::RESULTS_PER_PAGE) < user_count {
                match s.delivery {
                    crate::main_config::PageDelivery::Cgi => {
                        sget.insert("page".to_string(), (page + 1).to_string());
                        let a = sget
                            .iter()
                            .map(|a| format!("{}={}", a.0, a.1))
                            .collect::<Vec<String>>()
                            .join("&");
                        b.anchor(|ab| {
                            ab.text("Next page");
                            ab.href(format!("?{a}"));
                            ab
                        })
                        .line_break(|a| a);
                    }
                    crate::main_config::PageDelivery::DedicatedServer => {
                        b.anchor(|ab| {
                            ab.text("Next page");
                            ab.href(format!("applet.rs?id={}&action=manage_users&page={}", appletid, page + 1));
                            ab
                        })
                        .line_break(|a| a);
                    }
                };
            }
            b.line_break(|lb| lb);
            backlinks(b, appletid, sget, s);
            b
        });
    }

    async fn view_specific_user(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        use super::AppletTrait;
        let mut cert: Option<crate::ca::RawCertificateInfo> = None;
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
                if csr.is_none() {
                    rejection = Some(ca.get_rejection_reason_by_serial(serial.clone()).await);
                }
                myserial = crate::utility::encode_hex(&serial);
            }
        }

        html.body(|b| {
            if let Some(ci) = cert {
                let cert_der = ci.cert;
                use der::Decode;
                let cert: Result<x509_cert::certificate::CertificateInner, der::Error> =
                    x509_cert::Certificate::from_der(&cert_der);
                match cert {
                    Ok(cert) => {
                        if let Some(r) = ci.revoked {
                            b.text("CERTIFICATE IS REVOKED").line_break(|a| a);
                            crate::ca::do_show_revoked(b, r.data.revocation_reason);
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
                        for group in self.groups() {
                            b.anchor(|ab| {
                                ab.text(format!("Add to the {group} group"));
                                match s.delivery {
                                    crate::main_config::PageDelivery::Cgi => {
                                        sget.insert("applet_data".to_string(), group.to_string());
                                        sget.insert("step".to_string(), 2.to_string());
                                        let a = sget
                                            .iter()
                                            .map(|a| format!("{}={}", a.0, a.1))
                                            .collect::<Vec<String>>()
                                            .join("&");
                                        ab.href(format!("?{a}"));
                                    }
                                    crate::main_config::PageDelivery::DedicatedServer => {
                                        ab.href(format!("applet.rs?id={}&action=manage_users&step=2&serial={}&applet_data={}", appletid, myserial, group));
                                    }
                                };
                                ab
                            });
                            b.line_break(|a|a);
                        }
                    }
                    Err(e) => {

                    }
                }
            }
            backlinks(b, appletid, sget, s);
            b
        });
    }

    async fn add_user_to_group(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if admin {
            let mut success = false;
            if let Some(serialhex) = s.get.get("serial") {
                let serial: Result<Vec<u8>, std::num::ParseIntError> =
                    crate::utility::decode_hex(serialhex.as_str());
                if let Ok(serial) = serial {
                    if let Some(group) = s.get.get("applet_data") {
                        success = ca
                            .add_user_by_serial_to_applet_group(
                                &serial,
                                appletid,
                                group.to_string(),
                            )
                            .await;
                    }
                }
            }
            html.body(|b| {
                if success {
                    b.text("Added user to group");
                } else {
                    b.text("Failed to add user to group");
                }
                b.line_break(|a| a);

                backlinks(b, appletid, sget, s);
                b
            });
        }
    }

    async fn remove_user_from_group(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if admin {
            let mut success = false;

            let mut myserial = String::new();

            if let Some(serialhex) = s.get.get("serial") {
                let serial: Result<Vec<u8>, std::num::ParseIntError> =
                    crate::utility::decode_hex(serialhex.as_str());
                if let Ok(serial) = serial {
                    myserial = crate::utility::encode_hex(&serial);
                    if let Some(group) = s.get.get("applet_data") {
                        ca.delete_user_by_serial_from_applet_group(
                            &serial,
                            appletid,
                            group.to_string(),
                        )
                        .await;
                        success = true;
                    }
                }
            }
            html.body(|b| {
                if success {
                    b.text("Removed user from group");
                } else {
                    b.text("Failed to remove user from group");
                }
                b.line_break(|a| a);

                b.anchor(|ab| {
                    ab.text(format!("Back to user"));
                    match s.delivery {
                        crate::main_config::PageDelivery::Cgi => {
                            sget.remove("applet_data");
                            sget.insert("step".to_string(), 1.to_string());
                            let a = sget
                                .iter()
                                .map(|a| format!("{}={}", a.0, a.1))
                                .collect::<Vec<String>>()
                                .join("&");
                            ab.href(format!("?{a}"));
                        }
                        crate::main_config::PageDelivery::DedicatedServer => {
                            ab.href(format!(
                                "applet.rs?id={}&action=manage_users&step=1&serial={}",
                                appletid, myserial
                            ));
                        }
                    };
                    ab
                });

                backlinks(b, appletid, sget, s);
                b
            });
        }
    }

    async fn manage_users(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        use super::AppletTrait;
        if admin {
            let step = s
                .get
                .get("step")
                .map(|a| a.parse::<usize>().ok())
                .flatten()
                .unwrap_or(0);
            match step {
                1 => {
                    self.view_specific_user(admin, sget, html, appletid, userid, ca, s)
                        .await;
                }
                2 => {
                    self.add_user_to_group(admin, sget, html, appletid, userid, ca, s)
                        .await;
                }
                3 => {
                    self.remove_user_from_group(admin, sget, html, appletid, userid, ca, s)
                        .await;
                }
                _ => {
                    self.show_users_list(admin, sget, html, appletid, userid, ca, s)
                        .await;
                }
                _ => {}
            }
        }
    }

    /// Retrieve a single applet by name
    async fn retrieve_single_application(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
        appname: String,
    ) -> Option<CardApplication> {
        let row = medium
            .query_one(
                &format!("SELECT * FROM {app_table} WHERE name=? LIMIT 1"),
                &[DbValue::Text(appname)],
            )
            .await
            .ok()?;
        CardApplication::try_from(DbEntry::new(&row)).ok()
    }

    /// Retrieve a single applet by name
    async fn retrieve_single_application_by_aid(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
        aid: Vec<u8>,
    ) -> Option<CardApplication> {
        let row = medium
            .query_one(
                &format!("SELECT * FROM {app_table} WHERE aid=? LIMIT 1"),
                &[DbValue::Blob(aid)],
            )
            .await
            .ok()?;
        CardApplication::try_from(DbEntry::new(&row)).ok()
    }

    /// Retrieve a single applet by name
    async fn retrieve_single_key(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
        appname: String,
    ) -> Option<CardKey> {
        let row = medium
            .query_one(
                &format!("SELECT * FROM {app_table} WHERE name=? LIMIT 1"),
                &[DbValue::Text(appname)],
            )
            .await
            .ok()?;
        CardKey::try_from(DbEntry::new(&row)).ok()
    }

    /// Retrieve all applets
    async fn retrieve_all_card_applications(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
    ) -> Option<Vec<CardApplication>> {
        let rows = medium
            .query(&format!("SELECT * FROM {app_table}"), &[])
            .await
            .ok()?;
        let mut data = Vec::new();
        for row in rows {
            if let Ok(t) = CardApplication::try_from(DbEntry::new(&row)) {
                data.push(t);
            }
        }
        Some(data)
    }

    /// Retrieve a specific file template
    async fn retrieve_specific_file_template(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
        id: i64,
    ) -> Option<FileTemplateEntry> {
        let row = medium
            .query_one(
                &format!("SELECT * FROM {app_table} WHERE id=? LIMIT 1"),
                &[DbValue::int(id)],
            )
            .await
            .ok()?;
        FileTemplateEntry::try_from(DbEntry::new(&row)).ok()
    }

    /// Retrieve all file templates
    async fn retrieve_all_file_templates(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
    ) -> Option<Vec<FileTemplateEntry>> {
        let rows = medium
            .query(&format!("SELECT * FROM {app_table}"), &[])
            .await
            .ok()?;
        let mut data = Vec::new();
        for row in rows {
            if let Ok(t) = FileTemplateEntry::try_from(DbEntry::new(&row)) {
                data.push(t);
            }
        }
        Some(data)
    }

    /// Retrieve all applets
    async fn retrieve_all_keys(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
    ) -> Option<Vec<CardKey>> {
        let rows = medium
            .query(&format!("SELECT * FROM {app_table}"), &[])
            .await
            .ok()?;
        let mut data = Vec::new();
        for row in rows {
            if let Ok(t) = CardKey::try_from(DbEntry::new(&row)) {
                data.push(t);
            }
        }
        Some(data)
    }

    /// The wrapping policy for one stored key, or the safe default if it has none.
    ///
    /// A key created before policies existed has no row here. Defaulting to
    /// [`cards::KeyDerivation::PerCard`] at generation 1 is what keeps an un-migrated row
    /// from quietly behaving as a fleet-wide shared secret.
    async fn key_policy(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        policy_table: &str,
        key_id: i64,
    ) -> cards::KeyPolicy {
        if let Ok(row) = medium
            .query_one(
                &format!("SELECT * FROM {policy_table} WHERE id=? LIMIT 1"),
                &[DbValue::int(key_id)],
            )
            .await
        {
            if let Ok(mut policy) = cards::KeyPolicy::try_from(DbEntry::new(&row)) {
                policy.key_id = key_id;
                return policy;
            }
        }
        cards::KeyPolicy {
            key_id,
            ..Default::default()
        }
    }

    /// Record or replace the wrapping policy for a stored key.
    async fn set_key_policy(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        policy_table: &str,
        policy: &cards::KeyPolicy,
    ) -> Result<(), ()> {
        // Replace rather than insert-or-update, so a missing row and a stale row take the
        // same path on both backends.
        let _ = medium
            .execute(
                &format!("DELETE FROM {policy_table} WHERE id=?"),
                &[DbValue::int(policy.key_id)],
            )
            .await;
        medium
            .execute(
                &format!("INSERT INTO {policy_table} (id, mode, version) VALUES (?, ?, ?)"),
                &[
                    DbValue::int(policy.key_id),
                    DbValue::Text(policy.derivation.as_str().to_string()),
                    DbValue::int(policy.version),
                ],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// Raise the generation of a key so every card using it derives new material.
    ///
    /// This is the re-key half of "a compromised card is re-personalized rather than the
    /// fleet recalled". It changes what the authority would derive; the new bytes reach the
    /// card when that card is next programmed, which is the part that still needs a reader
    /// in front of it.
    async fn rotate_key(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        policy_table: &str,
        key_id: i64,
    ) -> Result<i64, ()> {
        let mut policy = self.key_policy(medium, policy_table, key_id).await;
        policy.version += 1;
        self.set_key_policy(medium, policy_table, &policy).await?;
        Ok(policy.version)
    }

    /// Register a card, or refresh its name if it is already known.
    async fn insert_card(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        card_table: &str,
        uid: Vec<u8>,
        name: String,
    ) -> Result<(), ()> {
        let existing = medium
            .query_one(
                &format!("SELECT * FROM {card_table} WHERE uid=? LIMIT 1"),
                &[DbValue::Blob(uid.clone())],
            )
            .await
            .ok();
        if existing.is_some() {
            medium
                .execute(
                    &format!("UPDATE {card_table} SET name=? WHERE uid=?"),
                    &[DbValue::Text(name), DbValue::Blob(uid)],
                )
                .await
                .map_err(|_| ())?;
            return Ok(());
        }
        medium
            .execute(
                &format!(
                    "INSERT INTO {card_table} (uid, name, status, created) VALUES (?, ?, ?, ?)"
                ),
                &[
                    DbValue::Blob(uid),
                    DbValue::Text(name),
                    DbValue::Text(cards::CardStatus::Issued.as_str().to_string()),
                    DbValue::Text(chrono::Utc::now().to_rfc3339()),
                ],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// Withdraw trust from a card.
    ///
    /// Revocation here is a statement by the authority about which card identities it will
    /// still derive key material for. A reader that checks nothing will still accept the
    /// card, so this has to be paired with whatever the deployment enforces at the gate;
    /// what it does guarantee is that the authority stops handing out keys for this uid.
    async fn revoke_card(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        card_table: &str,
        uid: &[u8],
    ) -> Result<(), ()> {
        medium
            .execute(
                &format!("UPDATE {card_table} SET status=?, revoked=? WHERE uid=?"),
                &[
                    DbValue::Text(cards::CardStatus::Revoked.as_str().to_string()),
                    DbValue::Text(chrono::Utc::now().to_rfc3339()),
                    DbValue::Blob(uid.to_vec()),
                ],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// List every card the authority knows.
    async fn retrieve_all_cards(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        card_table: &str,
    ) -> Option<Vec<CardRecord>> {
        let rows = medium
            .query(&format!("SELECT * FROM {card_table}"), &[])
            .await
            .ok()?;
        let mut data = Vec::new();
        for row in rows {
            if let Ok(t) = CardRecord::try_from(DbEntry::new(&row)) {
                data.push(t);
            }
        }
        Some(data)
    }

    /// Re-wrap every card key row that is still stored as plaintext.
    ///
    /// [`unwrap_card_key`] has to keep reading those rows, but while any exist the
    /// envelope can be stripped off one and the substitution would not be noticed. Running
    /// this leaves nothing in that state, after which
    /// [`REQUIRE_WRAPPED_KEYS_ENV`] can be turned on.
    async fn migrate_legacy_card_keys(&self, ca: &mut Ca, appletid: i64) -> Result<usize, ()> {
        let key_table = ca.get_applet_specific_table_name(appletid, "card_keys");
        let secret = card_key_secret(ca);
        let rows = ca
            .medium
            .query(&format!("SELECT id, `key` FROM {key_table}"), &[])
            .await
            .map_err(|_| ())?;
        let mut migrated = 0usize;
        for row in rows {
            let entry = DbEntry::new(&row);
            let id: i64 = match entry.row_data.get(0) {
                Ok(v) => v,
                Err(_) => continue,
            };
            let stored: Vec<u8> = match entry.row_data.get(1) {
                Ok(v) => v,
                Err(_) => continue,
            };
            if crate::tpm2::is_encrypted(&stored) {
                continue;
            }
            let wrapped = wrap_card_key(&secret, &key_table, &stored);
            ca.medium
                .execute(
                    &format!("UPDATE {key_table} SET `key` = ? WHERE id = ?"),
                    &[DbValue::Blob(wrapped), DbValue::int(id)],
                )
                .await
                .map_err(|_| ())?;
            migrated += 1;
        }
        if migrated > 0 {
            service::log::info!(
                "Re-wrapped {migrated} card key row(s) that were stored in the clear"
            );
        }
        Ok(migrated)
    }

    async fn create_application_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        if admin {
            let keys = self
                .retrieve_all_keys(
                    &ca.medium,
                    &ca.get_applet_specific_table_name(appletid, "card_keys"),
                )
                .await;
            html.body(|b| {
                b.form(|fb| {
                    fb.text("Name of application");
                    fb.line_break(|a| a);
                    fb.input(|i| i.name("application_name"));
                    fb.line_break(|a| a);
                    fb.text("AID of application");
                    fb.line_break(|a| a);
                    fb.input(|i| i.name("aid").type_("number").min("0").max("16777215"));
                    fb.line_break(|a| a);

                    if let Some(keys) = keys {
                        for i in 0..15 {
                            fb.thematic_break(|a| a);
                            fb.text(format!("Key {i}"));
                            fb.select(|sb| {
                                sb.name(format!("key{i}"));
                                sb.option(|ob| ob.value("NULL").text("None"));
                                for key in &keys {
                                    sb.option(|ob| {
                                        ob.value(format!("{}", key.id)).text(key.name.clone())
                                    });
                                }
                                sb
                            });
                            fb.line_break(|a| a);
                        }
                        fb.thematic_break(|a| a);
                    }

                    fb.input(|i| {
                        i.type_("hidden")
                            .name("applet_action")
                            .value("manage_applications")
                    });
                    fb.input(|i| i.type_("hidden").name("step").value("3"));
                    fb.line_break(|a| a);
                    fb.button(|b| b.text("Finish"));
                    fbm(fb);
                    fb
                });
                backlinks(b, appletid, sget, s);
                b
            });
        }
    }

    async fn modify_application_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        application: &CardApplication,
        fbm: F,
    ) {
        if admin {
            let keys = self
                .retrieve_all_keys(
                    &ca.medium,
                    &ca.get_applet_specific_table_name(appletid, "card_keys"),
                )
                .await;
            html.body(|b| {
                b.form(|fb| {
                    fb.text(format!("NAME: {}", application.name));
                    fb.line_break(|a| a);
                    fb.text(format!("AID: {:X?}", application.aid));
                    fb.line_break(|a| a);

                    if let Some(keys) = keys {
                        for i in 0..15 {
                            fb.thematic_break(|a| a);
                            fb.text(format!("Key {i}"));
                            fb.select(|sb| {
                                sb.name(format!("key{i}"));
                                sb.id(format!("key{i}"));
                                sb.option(|ob| ob.value("NULL").text("None"));
                                for key in &keys {
                                    sb.option(|ob| {
                                        ob.value(format!("{}", key.id)).text(key.name.clone());
                                        for ak in &application.key_ids {
                                            if ak.0 == i && ak.1 == key.id {
                                                ob.selected(true);
                                                break;
                                            }
                                        }
                                        ob
                                    });
                                }
                                sb
                            });
                            fb.line_break(|a| a);
                        }
                        fb.thematic_break(|a| a);
                    }
                    fb.input(|i| {
                        i.type_("hidden")
                            .name("application_name")
                            .value(application.name.clone())
                    });
                    fb.input(|i| {
                        i.type_("hidden")
                            .name("applet_action")
                            .value("manage_applications")
                    });
                    fb.input(|i| i.type_("hidden").name("step").value("4"));
                    fb.line_break(|a| a);
                    fb.button(|b| b.text("Update"));
                    fbm(fb);
                    fb
                });
                backlinks(b, appletid, sget, s);
                b
            });
        }
    }

    async fn insert_new_application(
        &self,
        ca: &mut Ca,
        appletid: i64,
        app: CardApplication,
    ) -> Result<(), ()> {
        let app_table = ca.get_applet_specific_table_name(appletid, "card_applications");
        ca.medium
            .execute(
                &format!("INSERT INTO {app_table} (aid, name) VALUES (?, ?)"),
                &[
                    DbValue::Blob(app.aid.to_vec()),
                    DbValue::Text(app.name.clone()),
                ],
            )
            .await
            .map_err(|_| ())?;
        for key in &app.key_ids {
            ca.medium
                .execute(
                    &format!("UPDATE {} SET key{} = ? WHERE name=?", app_table, key.0),
                    &[DbValue::int(key.1), DbValue::Text(app.name.clone())],
                )
                .await
                .map_err(|_| ())?;
        }
        Ok(())
    }

    async fn modify_application(
        &self,
        ca: &mut Ca,
        appletid: i64,
        app: CardApplication,
    ) -> Result<(), ()> {
        let app_table = ca.get_applet_specific_table_name(appletid, "card_applications");
        ca.medium
            .execute(
                &format!(
                    "UPDATE {} SET key0=NULL, key1=NULL, key2=NULL, key3=NULL, key4=NULL, key5=NULL, key6=NULL, key7=NULL, key8=NULL, key9=NULL, key10=NULL, key11=NULL, key12=NULL, key13=NULL, key14=NULL WHERE name=?",
                    app_table
                ),
                &[DbValue::Text(app.name.clone())],
            )
            .await
            .map_err(|_| ())?;
        for key in &app.key_ids {
            ca.medium
                .execute(
                    &format!("UPDATE {} SET key{} = ? WHERE name=?", app_table, key.0),
                    &[DbValue::int(key.1), DbValue::Text(app.name.clone())],
                )
                .await
                .map_err(|_| ())?;
        }
        Ok(())
    }

    async fn update_existing_application(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        mut application: CardApplication,
    ) {
        if admin {
            if let Some(form) = s.post.form() {
                if let Some(app_name) = form.get_first("application_name") {
                    let mut keys = Vec::new();
                    for i in 0..15 {
                        if let Some(v) = form.get_first(&format!("key{i}")) {
                            if let Ok(v) = v.parse::<i64>() {
                                keys.push((i, v));
                            }
                        }
                    }

                    application.key_ids = keys;
                    if self
                        .modify_application(ca, appletid, application)
                        .await
                        .is_ok()
                    {
                        html.body(|b| {
                            b.text("Application updated");
                            b.line_break(|a| a);
                            backlinks(b, appletid, sget, s);
                            b
                        });
                    } else {
                        html.body(|b| {
                            b.text("Failed to update application");
                            b.line_break(|a| a);
                            backlinks(b, appletid, sget, s);
                            b
                        });
                    }
                }
            }
        }
    }

    async fn submit_new_application_form(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if admin {
            if let Some(form) = s.post.form() {
                if let Some(app_name) = form.get_first("application_name") {
                    if let Some(app_aid) = form.get_first("aid") {
                        let app_aid = if let Ok(a) = app_aid.parse::<u32>() {
                            let aid_full = a.to_le_bytes();
                            Some([aid_full[2], aid_full[1], aid_full[0]])
                        } else {
                            None
                        };

                        let mut keys = Vec::new();
                        for i in 0..15 {
                            if let Some(v) = form.get_first(&format!("key{i}")) {
                                if let Ok(v) = v.parse::<i64>() {
                                    keys.push((i, v));
                                }
                            }
                        }

                        if let Some(app_aid) = app_aid {
                            let mut app = CardApplication::default();
                            app.name = app_name.to_string();
                            app.aid = app_aid;
                            app.key_ids = keys;
                            if self.insert_new_application(ca, appletid, app).await.is_ok() {
                                html.body(|b| {
                                    b.text("Application created");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            } else {
                                html.body(|b| {
                                    b.text("Failed to create application");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    async fn show_applications_list(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        app_table: &str,
    ) {
        if admin {
            let list = self
                .retrieve_all_card_applications(&ca.medium, app_table)
                .await;
            html.body(|b| {
                if let Some(list) = list {
                    for app in list {
                        b.thematic_break(|a| a);
                        b.anchor(|ab| {
                            ab.text(format!("{} application", app.name));
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert("applet_data".to_string(), app.name.clone());
                                    sget.insert("step".to_string(), 1.to_string());
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!("applet.rs?id={}&action=manage_applications&step=3&applet_data={}", appletid, app.name));
                                }
                            };
                            ab
                        });
                        b.line_break(|a|a);
                    }
                    b.thematic_break(|a| a);
                    b.anchor(|ab| {
                        ab.text(format!("Create new application"));
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                sget.insert("step".to_string(), 2.to_string());
                                let a = sget
                                    .iter()
                                    .map(|a| format!("{}={}", a.0, a.1))
                                    .collect::<Vec<String>>()
                                    .join("&");
                                ab.href(format!("?{a}"));
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                ab.href(format!("applet.rs?id={}&action=manage_applications&step=2", appletid));
                            }
                        };
                        ab
                    });
                    b.line_break(|a|a);
                }
                backlinks(b, appletid, sget, s);
                b
            });
        }
    }

    async fn manage_applications<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        let steps = s
            .post
            .form()
            .and_then(|f| f.get_first("step").map(|a| a.to_string()))
            .or(s.get.get("step").map(|a| a.clone()));
        let step = steps
            .map(|a| a.parse::<usize>().ok())
            .flatten()
            .unwrap_or(0);
        let app_table = ca.get_applet_specific_table_name(appletid, "card_applications");
        match step {
            1 => {
                if let Some(appname) = s.get.get("applet_data") {
                    if let Some(app) = self
                        .retrieve_single_application(&ca.medium, &app_table, appname.to_owned())
                        .await
                    {
                        self.modify_application_form(
                            admin, sget, html, appletid, userid, ca, s, &app, fbm,
                        )
                        .await;
                    }
                }
            }
            2 => {
                self.create_application_form(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            3 => {
                self.submit_new_application_form(admin, sget, html, appletid, userid, ca, s)
                    .await;
            }
            4 => {
                if let Some(appname) = s.get.get("applet_data") {
                    if let Some(app) = self
                        .retrieve_single_application(&ca.medium, &app_table, appname.to_owned())
                        .await
                    {
                        self.update_existing_application(
                            admin, sget, html, appletid, userid, ca, s, app,
                        )
                        .await;
                    }
                }
            }
            _ => {
                self.show_applications_list(admin, sget, html, appletid, userid, ca, s, &app_table)
                    .await;
            }
        }
    }

    async fn create_key_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        app_table: &str,
        fbm: F,
    ) {
        if admin {
            html.body(|b| {
                b.form(|fb| {
                    fb.text("Name of key");
                    fb.line_break(|a| a);
                    fb.input(|i| i.name("key_name"));
                    fb.line_break(|a| a);
                    fb.text("Key auth method");
                    fb.line_break(|a| a);
                    fb.select(|sb| {
                        sb.name("key_auth");
                        sb.option(|ob| ob.value("Native").text("Native desfire authentication"));
                        sb.option(|ob| ob.value("ISO").text("ISO 7816-4 authentication"));
                        sb
                    });
                    fb.line_break(|a| a);
                    fb.text("Key type");
                    fb.line_break(|a| a);
                    fb.select(|sb| {
                        sb.name("key_type");
                        // Offered from [`CardKeyType::ALL`] rather than listed here, so the
                        // set the form can post is the set the server will accept. Single
                        // DES and two-key triple DES are not offered; they remain readable
                        // in rows that predate the restriction, but issuing new credentials
                        // under a 56 bit or meet-in-the-middle weakened key puts every card
                        // carrying the application key within reach of an attacker who can
                        // afford the computation.
                        for k in CardKeyType::ALL {
                            sb.option(|ob| ob.value(k.as_str()).text(k.display()));
                        }
                        sb
                    });
                    fb.line_break(|a| a);
                    fb.input(|i| i.type_("hidden").name("applet_action").value("manage_keys"));
                    fb.line_break(|a| a);
                    fb.input(|i| i.type_("hidden").name("step").value("3"));
                    fb.line_break(|a| a);
                    fb.button(|b| b.text("Finish"));
                    fbm(fb);
                    fb
                })
            });
        }
    }

    async fn insert_new_key(&self, ca: &mut Ca, appletid: i64, mut app: CardKey) -> Result<(), ()> {
        let app_table = ca.get_applet_specific_table_name(appletid, "card_keys");
        // Never put usable key material in the database in the clear.
        let secret = card_key_secret(ca);
        app.key = wrap_card_key(&secret, &app_table, &app.key);
        ca.medium
            .execute(
                // `key` is a word mysql reserves, so it has to be quoted to be a column name
                // there.
                &format!(
                    "INSERT INTO {app_table} (name, `key`, keytype, auth) VALUES (?, ?, ?, ?)"
                ),
                &[
                    DbValue::Text(app.name),
                    DbValue::Blob(app.key),
                    DbValue::Text(app.keytype),
                    DbValue::Text(app.auth),
                ],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    async fn submit_new_key_form(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        app_table: &str,
    ) {
        if admin {
            if let Some(form) = s.post.form() {
                if let Some(app_name) = form.get_first("key_name") {
                    if let Some(key_auth) = form.get_first("key_auth") {
                        if let Some(key_type) = form.get_first("key_type") {
                            // Both of these arrive from the form and end up naming a Java
                            // enum constant on the card. A value that is not one of the
                            // known ones used to fall through to a zero length key that was
                            // still stored with a plausible looking `keytype`; zero padding
                            // then turns that into an all zero (publicly known) application
                            // or master key on every card issued against the row.
                            let Some(auth) = CardKeyAuth::from_stored(key_auth) else {
                                html.body(|b| {
                                    b.text("Unsupported key authentication method");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                                return;
                            };
                            let Some(kind) = CardKeyType::from_stored(key_type) else {
                                html.body(|b| {
                                    b.text("Unsupported key type");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                                return;
                            };
                            let mut app = CardKey::default();
                            // `OsRng` rather than the thread rng: this is issuer key
                            // material, and going straight to the operating system keeps
                            // the answer independent of whether anything else in this
                            // process has drawn from the shared generator.
                            use rand::rngs::OsRng;
                            let mut key = Zeroizing::new(vec![0u8; kind.length()]);
                            OsRng.fill_bytes(&mut key);
                            app.key = key.to_vec();
                            // Never insert a key whose length disagrees with the type it is
                            // recorded as; it is unusable at best and silently weak at worst.
                            if app.key.len() != kind.length() {
                                html.body(|b| {
                                    b.text("Failed to create key");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                                return;
                            }
                            app.name = app_name.to_string();
                            app.keytype = kind.as_str().to_string();
                            app.auth = auth.as_str().to_string();

                            let created = self.insert_new_key(ca, appletid, app).await.is_ok();
                            audit(
                                ca,
                                s,
                                "desfire_key_create",
                                Some(app_name.to_string()),
                                if created { "created" } else { "failed" },
                            )
                            .await;
                            if created {
                                html.body(|b| {
                                    b.text("Key created");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            } else {
                                html.body(|b| {
                                    b.text("Failed to create key");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    async fn view_specific_key<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        key_table: &str,
        fbm: F,
    ) {
        if admin {
            if let Some(appname) = s.get.get("applet_data") {
                if let Some(app) = self
                    .retrieve_single_key(&ca.medium, key_table, appname.to_owned())
                    .await
                {
                    let policy_table =
                        ca.get_applet_specific_table_name(appletid, "card_key_policies");
                    let policy = self.key_policy(&ca.medium, &policy_table, app.id).await;
                    let name = app.name.clone();
                    let keytype = app.keytype.clone();
                    let auth = app.auth.clone();
                    html.body(|b| {
                        b.text(format!("NAME: {name}"));
                        b.line_break(|a| a);
                        b.text(format!("AUTH: {auth}"));
                        b.line_break(|a| a);
                        b.text(format!("KEYTYPE: {keytype}"));
                        b.line_break(|a| a);
                        // How this key becomes the bytes on a card, and which generation of
                        // it. An operator deciding whether a compromised card can be re-keyed
                        // needs both, and neither was visible anywhere.
                        b.text(format!("DERIVATION: {}", policy.derivation.as_str()));
                        b.line_break(|a| a);
                        b.text(format!("GENERATION: {}", policy.version));
                        b.line_break(|a| a);
                        if policy.derivation == cards::KeyDerivation::Shared {
                            b.text(
                "This key is shared: every card using it holds the same secret, so one \
                 extracted key clones the fleet. Intended only for reader infrastructure \
                 that must all agree.",
                            )
                            .line_break(|a| a);
                        }
                        if is_legacy_key_type(&keytype) {
                            b.text(
                                "This key type is broken and can no longer be issued. \
                                    Replace it and re-key any card that uses it.",
                            )
                            .line_break(|a| a);
                        }
                        b.text(
                            "The key material itself is never shown. Rotating raises the \
                             generation, so cards derived against this row get new bytes the \
                             next time they are programmed.",
                        )
                        .line_break(|a| a);
                        b.form(|fb| {
                            fb.input(|i| i.type_("hidden").name("key_name").value(name.clone()));
                            fb.input(|i| {
                                i.type_("hidden").name("applet_action").value("manage_keys")
                            });
                            fb.input(|i| i.type_("hidden").name("step").value("4"));
                            fb.button(|bt| bt.text("Rotate to the next generation"));
                            fbm(fb);
                            fb
                        });
                        b.line_break(|a| a);
                        backlinks(b, appletid, sget, s);
                        b
                    });
                    let _ = userid;
                }
            }
        }
    }

    async fn show_keys_list<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        key_table: &str,
        fbm: F,
    ) {
        if admin {
            let list = self.retrieve_all_keys(&ca.medium, key_table).await;
            html.body(|b| {
                if let Some(list) = list {
                    for app in list {
                        b.thematic_break(|a| a);
                        b.anchor(|ab| {
                            ab.text(format!("{} key", app.name));
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert("applet_data".to_string(), app.name.clone());
                                    sget.insert("step".to_string(), 1.to_string());
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!(
                                        "applet.rs?id={}&action=manage_keys&step=1&applet_data={}",
                                        appletid, app.name
                                    ));
                                }
                            };
                            ab
                        });
                        b.line_break(|a| a);
                    }
                    b.thematic_break(|a| a);
                    b.anchor(|ab| {
                        ab.text(format!("Create new key"));
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                sget.insert("step".to_string(), 2.to_string());
                                let a = sget
                                    .iter()
                                    .map(|a| format!("{}={}", a.0, a.1))
                                    .collect::<Vec<String>>()
                                    .join("&");
                                ab.href(format!("?{a}"));
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                ab.href(format!(
                                    "applet.rs?id={}&action=manage_keys&step=2",
                                    appletid
                                ));
                            }
                        };
                        ab
                    });
                    b.line_break(|a| a);
                }
                // Re-wrapping plaintext rows has to be an operator action, and it has to be
                // reachable, or requiring the envelope is only theoretically available.
                b.thematic_break(|a| a);
                b.text(
                    "Keys are stored wrapped. Rows written before that was true hold the \
                     material directly, and while any exist the envelope can be stripped off \
                     one without that being noticed.",
                )
                .line_break(|a| a);
                b.form(|fb| {
                    fb.input(|i| i.type_("hidden").name("applet_action").value("manage_keys"));
                    fb.input(|i| i.type_("hidden").name("step").value("5"));
                    fb.button(|bt| bt.text("Re-wrap any keys still stored in the clear"));
                    fbm(fb);
                    fb
                });
                b.line_break(|a| a);
                backlinks(b, appletid, sget, s);
                b
            });
            let _ = userid;
        }
    }

    async fn manage_keys<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        let steps = s
            .post
            .form()
            .and_then(|f| f.get_first("step").map(|a| a.to_string()))
            .or(s.get.get("step").map(|a| a.clone()));
        let step = steps
            .map(|a| a.parse::<usize>().ok())
            .flatten()
            .unwrap_or(0);
        let key_table = ca.get_applet_specific_table_name(appletid, "card_keys");
        match step {
            1 => {
                self.view_specific_key(admin, sget, html, appletid, userid, ca, s, &key_table, fbm)
                    .await;
            }
            2 => {
                self.create_key_form(admin, sget, html, appletid, userid, ca, s, &key_table, fbm)
                    .await;
            }
            3 => {
                self.submit_new_key_form(admin, sget, html, appletid, userid, ca, s, &key_table)
                    .await;
            }
            4 => {
                self.rotate_key_action(admin, sget, html, appletid, userid, ca, s, &key_table)
                    .await;
            }
            5 => {
                self.migrate_keys_action(admin, sget, html, appletid, userid, ca, s)
                    .await;
            }
            _ => {
                self.show_keys_list(admin, sget, html, appletid, userid, ca, s, &key_table, fbm)
                    .await;
            }
        }
    }

    /// Raise a key's generation, so cards derived against it get new material.
    ///
    /// Reachable only by POST. A link that changed key generations would be a state change
    /// on a page load, and the cross-site protections cover forms rather than navigation.
    async fn rotate_key_action(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        _userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        key_table: &str,
    ) {
        if !admin {
            return;
        }
        let name = s
            .post
            .form()
            .and_then(|f| f.get_first("key_name").map(|a| a.to_string()));
        let Some(name) = name else {
            html.body(|b| {
                b.text("No key named in the request");
                b.line_break(|a| a);
                backlinks(b, appletid, sget, s);
                b
            });
            return;
        };
        let policy_table = ca.get_applet_specific_table_name(appletid, "card_key_policies");
        let mut message = "Failed to rotate key".to_string();
        let mut ok = false;
        if let Some(key) = self
            .retrieve_single_key(&ca.medium, key_table, name.clone())
            .await
        {
            match self.rotate_key(&ca.medium, &policy_table, key.id).await {
                Ok(version) => {
                    message = format!("Key {name} moved to generation {version}");
                    ok = true;
                }
                Err(_) => {
                    message = format!("Failed to rotate {name}");
                }
            }
        }
        audit(
            ca,
            s,
            "desfire_key_rotate",
            Some(name),
            if ok { "ok" } else { "failed" },
        )
        .await;
        html.body(|b| {
            b.text(message);
            b.line_break(|a| a);
            backlinks(b, appletid, sget, s);
            b
        });
    }

    /// Re-wrap every card key still stored as plaintext.
    ///
    /// An explicit operator action rather than something done on a page read: it writes to
    /// the key column of every row, and an administrator should decide when that happens and
    /// see how many rows it touched.
    async fn migrate_keys_action(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        _userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if !admin {
            return;
        }
        let (message, ok) = match self.migrate_legacy_card_keys(ca, appletid).await {
            Ok(n) => (format!("Re-wrapped {n} card key row(s)"), true),
            Err(_) => ("Failed to re-wrap card keys".to_string(), false),
        };
        audit(
            ca,
            s,
            "desfire_key_migrate",
            None,
            if ok { "ok" } else { "failed" },
        )
        .await;
        html.body(|b| {
            b.text(message);
            b.line_break(|a| a);
            if require_wrapped_keys() {
                b.text(format!(
                    "{REQUIRE_WRAPPED_KEYS_ENV} is set, so unwrapped rows are refused."
                ));
            } else {
                b.text(format!(
                    "Unwrapped rows are still accepted. Once this reports zero, set \
                     {REQUIRE_WRAPPED_KEYS_ENV} to require the envelope."
                ));
            }
            b.line_break(|a| a);
            backlinks(b, appletid, sget, s);
            b
        });
    }

    /// List the cards this authority has issued.
    async fn show_cards_list<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        _userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        card_table: &str,
        fbm: F,
    ) {
        if !admin {
            return;
        }
        let list = self.retrieve_all_cards(&ca.medium, card_table).await;
        html.body(|b| {
            if let Some(list) = list {
                if list.is_empty() {
                    b.text("No cards recorded yet.");
                    b.line_break(|a| a);
                }
                for card in list.iter() {
                    b.thematic_break(|a| a);
                    b.text(format!("CARD {}", crate::utility::encode_hex(&card.uid)));
                    b.line_break(|a| a);
                    b.text(format!("NAME: {}", card.name));
                    b.line_break(|a| a);
                    b.text(format!("STATUS: {}", card.status.as_str()));
                    b.line_break(|a| a);
                    b.text(format!("ENROLLED: {}", card.created));
                    b.line_break(|a| a);
                    if let Some(revoked) = &card.revoked {
                        b.text(format!("REVOKED: {revoked}"));
                        b.line_break(|a| a);
                    }
                }
                // One revoke form for the whole page rather than one per card. The
                // anti-forgery field is appended by `fbm`, which the caller hands over as a
                // `FnOnce` and can therefore only be spent once; a form per row would also
                // invite double submission of whichever button was last rendered.
                let issued: Vec<&CardRecord> = list
                    .iter()
                    .filter(|c| c.status == cards::CardStatus::Issued)
                    .collect();
                if !issued.is_empty() {
                    b.thematic_break(|a| a);
                    b.text(
                        "Revoke a card. The authority stops deriving key material for it; \
                         readers that check nothing will still accept the plastic, so pair \
                         this with whatever the gates enforce.",
                    )
                    .line_break(|a| a);
                    b.form(|fb| {
                        fb.select(|sb| {
                            sb.name("card_uid");
                            for c in issued.iter() {
                                sb.option(|ob| {
                                    ob.value(crate::utility::encode_hex(&c.uid)).text(format!(
                                        "{} - {}",
                                        crate::utility::encode_hex(&c.uid),
                                        c.name
                                    ))
                                });
                            }
                            sb
                        });
                        fb.input(|i| {
                            i.type_("hidden")
                                .name("applet_action")
                                .value("manage_cards")
                        });
                        fb.input(|i| i.type_("hidden").name("step").value("4"));
                        fb.button(|bt| bt.text("Revoke selected card"));
                        fbm(fb);
                        fb
                    });
                    b.line_break(|a| a);
                }
            }
            b.thematic_break(|a| a);
            b.anchor(|ab| {
                ab.text("Record a new card");
                match s.delivery {
                    crate::main_config::PageDelivery::Cgi => {
                        sget.insert("step".to_string(), 2.to_string());
                        let a = sget
                            .iter()
                            .map(|a| format!("{}={}", a.0, a.1))
                            .collect::<Vec<String>>()
                            .join("&");
                        ab.href(format!("?{a}"));
                    }
                    crate::main_config::PageDelivery::DedicatedServer => {
                        ab.href(format!(
                            "applet.rs?id={}&action=manage_cards&step=2",
                            appletid
                        ));
                    }
                };
                ab
            });
            b.line_break(|a| a);
            backlinks(b, appletid, sget, s);
            b
        });
    }

    /// The form that records a card.
    async fn create_card_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        html: &mut html::root::builders::HtmlBuilder,
        fbm: F,
    ) {
        if !admin {
            return;
        }
        html.body(|b| {
            b.form(|fb| {
                fb.text("Card uid in hex");
                fb.line_break(|a| a);
                fb.input(|i| i.name("card_uid"));
                fb.line_break(|a| a);
                fb.text("Name or holder");
                fb.line_break(|a| a);
                fb.input(|i| i.name("card_name"));
                fb.line_break(|a| a);
                fb.input(|i| {
                    i.type_("hidden")
                        .name("applet_action")
                        .value("manage_cards")
                });
                fb.line_break(|a| a);
                fb.input(|i| i.type_("hidden").name("step").value("3"));
                fb.line_break(|a| a);
                fb.button(|bt| bt.text("Record card"));
                fbm(fb);
                fb
            });
            b
        });
    }

    /// Handle the card form: record a card, or revoke one.
    ///
    /// The uid is checked rather than trusted: it arrives as text, and an empty or odd one
    /// would otherwise create an identity that no card can ever match, or panic the decoder.
    async fn submit_card_form(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        _userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        card_table: &str,
    ) {
        if !admin {
            return;
        }
        let step = s
            .post
            .form()
            .and_then(|f| f.get_first("step").map(|a| a.to_string()))
            .unwrap_or_default();
        let uid_hex = s
            .post
            .form()
            .and_then(|f| f.get_first("card_uid").map(|a| a.to_string()));
        let mut message = "Nothing submitted".to_string();
        let mut action = "desfire_card_enroll";
        let mut ok = false;
        if let Some(uid_hex) = uid_hex.clone() {
            match crate::utility::decode_hex(&uid_hex) {
                Ok(uid) if !uid.is_empty() && uid.len() <= 10 => {
                    // 10 bytes is the longest uid DESFire can present; accepting anything
                    // longer would let a typo create a card no reader can ever name.
                    // Rendered once here, because `insert_card` takes the uid by value and
                    // the confirmation below is built after that move.
                    let shown = crate::utility::encode_hex(&uid);
                    let subject = Some(shown.clone());
                    if step == "4" {
                        action = "desfire_card_revoke";
                        if self.revoke_card(&ca.medium, card_table, &uid).await.is_ok() {
                            message = format!("Card {shown} revoked");
                            ok = true;
                        } else {
                            message = "Failed to revoke card".to_string();
                        }
                    } else {
                        let name = s
                            .post
                            .form()
                            .and_then(|f| f.get_first("card_name").map(|a| a.to_string()))
                            .unwrap_or_default();
                        if self
                            .insert_card(&ca.medium, card_table, uid, name)
                            .await
                            .is_ok()
                        {
                            message = format!("Card {shown} recorded");
                            ok = true;
                        } else {
                            message = "Failed to record card".to_string();
                        }
                    }
                    audit(ca, s, action, subject, if ok { "ok" } else { "failed" }).await;
                }
                Ok(_) => {
                    message = "A card uid must be between 1 and 10 bytes of hex".to_string();
                    audit(ca, s, action, Some(uid_hex), "refused: bad uid").await;
                }
                Err(e) => {
                    message = format!("Card uid is not valid hex: {e}");
                    audit(ca, s, action, Some(uid_hex), "refused: unparseable uid").await;
                }
            }
        }
        html.body(|b| {
            b.text(message);
            b.line_break(|a| a);
            backlinks(b, appletid, sget, s);
            b
        });
    }

    /// The cards page: who holds a credential, and taking one away.
    async fn manage_cards<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        let steps = s
            .post
            .form()
            .and_then(|f| f.get_first("step").map(|a| a.to_string()))
            .or(s.get.get("step").map(|a| a.clone()));
        let step = steps
            .map(|a| a.parse::<usize>().ok())
            .flatten()
            .unwrap_or(0);
        let card_table = ca.get_applet_specific_table_name(appletid, "cards");
        match step {
            2 => {
                self.create_card_form(admin, html, fbm).await;
            }
            3 | 4 => {
                self.submit_card_form(admin, sget, html, appletid, userid, ca, s, &card_table)
                    .await;
            }
            _ => {
                self.show_cards_list(admin, sget, html, appletid, userid, ca, s, &card_table, fbm)
                    .await;
            }
        }
    }

    async fn view_specific_file_template<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        if admin {
            if let Some(template_id) = s.get.get("applet_data") {
                if let Ok(id) = template_id.parse::<i64>() {
                    let key_table = ca.get_applet_specific_table_name(appletid, "file_templates");
                    if let Some(template) = self
                        .retrieve_specific_file_template(&ca.medium, &key_table, id)
                        .await
                    {
                        html.body(|b| {
                            b.text(format!("NAME: {}", template.name));
                            b.line_break(|a| a);
                            if let Ok(temp) = toml::from_str(&template.definition) {
                                let temp: FileTemplate = temp;
                                temp.html_form(b, |fb| {
                                    fb.input(|i| {
                                        i.type_("hidden")
                                            .name("applet_action")
                                            .value("manage_file_templates")
                                    });
                                    fb.input(|i| {
                                        i.type_("hidden")
                                            .name("template_id")
                                            .value(format!("{}", id))
                                    });
                                    fb.input(|i| i.type_("hidden").name("step").value("4"));
                                    fb.button(|b| b.text("Update"));
                                    fbm(fb);
                                });
                            }
                            backlinks(b, appletid, sget, s);
                            b
                        });
                    }
                }
            }
        }
    }

    async fn insert_new_file_template(
        &self,
        ca: &mut Ca,
        appletid: i64,
        name: String,
        template: FileTemplate,
    ) -> Result<(), ()> {
        let table = ca.get_applet_specific_table_name(appletid, "file_templates");
        ca.medium
            .execute(
                &format!("INSERT INTO {table} (name, definition) VALUES (?, ?)"),
                &[
                    DbValue::Text(name),
                    DbValue::Text(toml::to_string(&template).unwrap()),
                ],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    async fn update_file_template(
        &self,
        ca: &mut Ca,
        appletid: i64,
        name: String,
        template: FileTemplate,
        templateid: i64,
    ) -> Result<(), ()> {
        let table = ca.get_applet_specific_table_name(appletid, "file_templates");
        let sql = ca
            .medium
            .upsert_statement(&table, &["id", "name", "definition"]);
        ca.medium
            .execute(
                &sql,
                &[
                    DbValue::int(templateid),
                    DbValue::Text(name),
                    DbValue::Text(toml::to_string(&template).unwrap()),
                ],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    async fn create_file_template_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        if admin {
            html.body(|b| {
                b.form(|fb| {
                    fb.text("Name of file template");
                    fb.line_break(|a| a);
                    fb.input(|i| i.name("template_name"));
                    fb.line_break(|a| a);
                    fb.select(|sb| {
                        sb.name("definition");
                        use strum::IntoEnumIterator;
                        for f in FileTemplate::iter() {
                            let encoded = crate::utility::build_toml_string(&f);
                            sb.option(|ob| ob.value(encoded).text(f.name().to_string()));
                        }
                        sb
                    });
                    fb.line_break(|a| a);
                    fb.input(|i| {
                        i.type_("hidden")
                            .name("applet_action")
                            .value("manage_file_templates")
                    });
                    fb.line_break(|a| a);
                    fb.input(|i| i.type_("hidden").name("step").value("3"));
                    fb.line_break(|a| a);
                    fb.button(|b| b.text("Finish"));
                    fbm(fb);
                    fb
                })
            });
        }
    }

    async fn submit_new_file_template_form(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if admin {
            if let Some(form) = s.post.form() {
                if let Some(name) = form.get_first("template_name") {
                    if let Some(definition) = form.get_first("definition") {
                        if let Some(template) = crate::utility::decode_toml_string(definition) {
                            let template: FileTemplate = template;
                            if self
                                .insert_new_file_template(ca, appletid, name.to_string(), template)
                                .await
                                .is_ok()
                            {
                                html.body(|b| {
                                    b.text("File template created");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            } else {
                                html.body(|b| {
                                    b.text("Failed to create file template");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    async fn show_file_templates_list(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if admin {
            let key_table = ca.get_applet_specific_table_name(appletid, "file_templates");
            let list = self
                .retrieve_all_file_templates(&ca.medium, &key_table)
                .await;
            html.body(|b| {
                if let Some(list) = list {
                    for app in list {
                        if let Ok(ft) = toml::from_str(&app.definition) {
                            let ft: FileTemplate = ft;
                            b.thematic_break(|a| a);
                            b.anchor(|ab| {
                                ab.text(format!("{} template", app.name.clone()));
                                match s.delivery {
                                    crate::main_config::PageDelivery::Cgi => {
                                        sget.insert("applet_data".to_string(), format!("{}", app.id));
                                        sget.insert("step".to_string(), 1.to_string());
                                        let a = sget
                                            .iter()
                                            .map(|a| format!("{}={}", a.0, a.1))
                                            .collect::<Vec<String>>()
                                            .join("&");
                                        ab.href(format!("?{a}"));
                                    }
                                    crate::main_config::PageDelivery::DedicatedServer => {
                                        ab.href(format!(
                                            "applet.rs?id={}&action=manage_file_templates&step=3&applet_data={}",
                                            appletid, app.id
                                        ));
                                    }
                                };
                                ab
                            });
                            b.line_break(|a| a);
                        }
                    }
                    b.thematic_break(|a| a);
                    b.anchor(|ab| {
                        ab.text(format!("Create new file template"));
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                sget.insert("step".to_string(), 2.to_string());
                                let a = sget
                                    .iter()
                                    .map(|a| format!("{}={}", a.0, a.1))
                                    .collect::<Vec<String>>()
                                    .join("&");
                                ab.href(format!("?{a}"));
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                ab.href(format!(
                                    "applet.rs?id={}&action=manage_file_templates&step=2",
                                    appletid
                                ));
                            }
                        };
                        ab
                    });
                    b.line_break(|a| a);
                }
                backlinks(b, appletid, sget, s);
                b
            });
        }
    }

    async fn manage_file_templates<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        let steps = s
            .post
            .form()
            .and_then(|f| f.get_first("step").map(|a| a.to_string()))
            .or(s.get.get("step").map(|a| a.clone()));
        let step = steps
            .map(|a| a.parse::<usize>().ok())
            .flatten()
            .unwrap_or(0);
        match step {
            1 => {
                self.view_specific_file_template(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            2 => {
                self.create_file_template_form(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            3 => {
                self.submit_new_file_template_form(admin, sget, html, appletid, userid, ca, s)
                    .await;
            }
            4 => {
                if admin {
                    if let Some(form) = s.post.form() {
                        if let Some(templateid_str) = form.get_first("template_id") {
                            if let Ok(templateid) = templateid_str.parse::<i64>() {
                                let tablename =
                                    ca.get_applet_specific_table_name(appletid, "file_templates");
                                if let Some(template) = self
                                    .retrieve_specific_file_template(
                                        &ca.medium, &tablename, templateid,
                                    )
                                    .await
                                {
                                    if let Ok(ftemplate) = toml::from_str(&template.definition) {
                                        let mut ftemplate: FileTemplate = ftemplate;
                                        ftemplate.apply_form_data(form);
                                        if self
                                            .update_file_template(
                                                ca,
                                                appletid,
                                                template.name.clone(),
                                                ftemplate,
                                                templateid,
                                            )
                                            .await
                                            .is_ok()
                                        {
                                            html.body(|b| {
                                                b.text("File template updated");
                                                b.line_break(|a| a);
                                                backlinks(b, appletid, sget, s);
                                                b
                                            });
                                        } else {
                                            html.body(|b| {
                                                b.text("Failed to update file template");
                                                b.line_break(|a| a);
                                                backlinks(b, appletid, sget, s);
                                                b
                                            });
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
            _ => {
                self.show_file_templates_list(admin, sget, html, appletid, userid, ca, s)
                    .await;
            }
        }
    }

    /// Retrieve a specific file template
    async fn retrieve_specific_application_instance(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
        id: i64,
    ) -> Option<ApplicationBuilder> {
        let row = medium
            .query_one(
                &format!("SELECT * FROM {app_table} WHERE id=? LIMIT 1"),
                &[DbValue::int(id)],
            )
            .await
            .ok()?;
        ApplicationBuilder::try_from(DbEntry::new(&row)).ok()
    }

    /// Retrieve all file templates
    async fn retrieve_all_application_instances(
        &self,
        medium: &crate::ca::CaCertificateStorage,
        app_table: &str,
    ) -> Option<Vec<ApplicationBuilder>> {
        let rows = medium
            .query(&format!("SELECT * FROM {app_table}"), &[])
            .await
            .ok()?;
        let mut data = Vec::new();
        for row in rows {
            if let Ok(t) = ApplicationBuilder::try_from(DbEntry::new(&row)) {
                data.push(t);
            }
        }
        Some(data)
    }

    async fn view_specific_application_instance<
        F: FnOnce(&mut html::forms::builders::FormBuilder),
    >(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        if admin {
            if let Some(template_id) = s.get.get("applet_data") {
                if let Ok(template_id) = template_id.parse::<i64>() {
                    let tablename =
                        ca.get_applet_specific_table_name(appletid, "application_builder");
                    if let Some(template) = self
                        .retrieve_specific_application_instance(&ca.medium, &tablename, template_id)
                        .await
                    {
                        let apptablename =
                            ca.get_applet_specific_table_name(appletid, "card_applications");
                        if let Some(card_app) = self
                            .retrieve_single_application_by_aid(
                                &ca.medium,
                                &apptablename,
                                template.card_app_aid.clone(),
                            )
                            .await
                        {
                            let mut files = Vec::new();
                            if let Some(f) = template
                                .get_file_builders(appletid, template_id, ca, self)
                                .await
                            {
                                let mut v: Vec<_> = f.into_iter().collect();
                                v.sort_by(|x, y| x.0.cmp(&y.0));
                                files = v;
                            }
                            let mut expected = 0;
                            for num in &files {
                                if num.0 == expected {
                                    expected += 1;
                                } else if num.0 > expected {
                                    break;
                                }
                            }
                            let next_id = expected;
                            html.body(|b| {
                                b.text(format!("NAME: {}", template.name));
                                b.line_break(|a| a);
                                b.text(format!("Application {}", card_app.name));
                                b.line_break(|a| a);
                                for f in files {
                                    b.thematic_break(|a|a );
                                    b.text(format!("File {}: {}", f.0, f.1.description()));
                                }
                                b.thematic_break(|a|a );
                                b.anchor(|ab| {
                                    ab.text(format!("Add a file"));
                                    match s.delivery {
                                        crate::main_config::PageDelivery::Cgi => {
                                            sget.insert("step".to_string(), 4.to_string());
                                            sget.insert("application_instance_id".to_string(), template_id.to_string());
                                            sget.insert("file_number".to_string(), next_id.to_string());
                                            let a = sget
                                                .iter()
                                                .map(|a| format!("{}={}", a.0, a.1))
                                                .collect::<Vec<String>>()
                                                .join("&");
                                            ab.href(format!("?{a}"));
                                        }
                                        crate::main_config::PageDelivery::DedicatedServer => {
                                            ab.href(format!(
                                                "applet.rs?id={}&action=manage_file_templates&step=4&application_instance_id={}",
                                                appletid,
                                                template_id
                                            ));
                                        }
                                    };
                                    ab
                                });
                                b.line_break(|a| a);
                                backlinks(b, appletid, sget, s);
                                b
                            });
                        }
                    }
                }
            }
        }
    }

    async fn create_application_instance_form<
        F: FnOnce(&mut html::forms::builders::FormBuilder),
    >(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        if admin {
            let app_table = ca.get_applet_specific_table_name(appletid, "card_applications");
            let file_number = s
                .get
                .get("new_file_number")
                .map(|a| a.to_owned())
                .unwrap_or(0.to_string());
            let mut applications = Vec::new();
            if let Some(a) = self
                .retrieve_all_card_applications(&ca.medium, &app_table)
                .await
            {
                applications = a;
            }
            html.body(|b| {
                b.form(|fb| {
                    fb.text("Name of application instance");
                    fb.line_break(|a| a);
                    fb.input(|i| i.name("instance_name"));
                    fb.line_break(|a| a);
                    fb.select(|sb| {
                        sb.name("application");
                        for f in &applications {
                            sb.option(|ob| {
                                ob.value(crate::utility::encode_hex(&f.aid))
                                    .text(f.name.clone())
                            });
                        }
                        sb
                    });
                    fb.line_break(|a| a);
                    fb.input(|i| i.type_("hidden").name("new_file_number").value(file_number));
                    fb.line_break(|a| a);
                    fb.input(|i| {
                        i.type_("hidden")
                            .name("applet_action")
                            .value("manage_application_instances")
                    });
                    fb.line_break(|a| a);
                    fb.input(|i| i.type_("hidden").name("step").value("3"));
                    fb.line_break(|a| a);
                    fb.button(|b| b.text("Finish"));
                    fbm(fb);
                    fb
                })
            });
        }
    }

    async fn insert_new_application_instance(
        &self,
        ca: &mut Ca,
        appletid: i64,
        name: String,
        aid: Vec<u8>,
    ) -> Result<(), ()> {
        let table = ca.get_applet_specific_table_name(appletid, "application_builder");
        ca.medium
            .execute(
                &format!("INSERT INTO {table} (name, card_application_aid) VALUES (?, ?)"),
                &[DbValue::Text(name), DbValue::Blob(aid)],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    async fn submit_new_application_instance_form(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if admin {
            if let Some(form) = s.post.form() {
                if let Some(name) = form.get_first("instance_name") {
                    if let Some(application) = form.get_first("application") {
                        if let Ok(aid) = crate::utility::decode_hex(application) {
                            if self
                                .insert_new_application_instance(
                                    ca,
                                    appletid,
                                    name.to_string(),
                                    aid,
                                )
                                .await
                                .is_ok()
                            {
                                html.body(|b| {
                                    b.text("Application instance created");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            } else {
                                html.body(|b| {
                                    b.text("Failed to create application instance");
                                    b.line_break(|a| a);
                                    backlinks(b, appletid, sget, s);
                                    b
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    async fn show_application_instance_list(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) {
        if admin {
            let key_table = ca.get_applet_specific_table_name(appletid, "application_builder");
            let list = self
                .retrieve_all_application_instances(&ca.medium, &key_table)
                .await;
            let mut full_app_instance_list = Vec::new();
            if let Some(list) = list {
                let app_table = ca.get_applet_specific_table_name(appletid, "card_applications");
                for app in list {
                    if let Some(application) = self
                        .retrieve_single_application_by_aid(
                            &ca.medium,
                            &app_table,
                            app.card_app_aid.clone(),
                        )
                        .await
                    {
                        if let Some(fb) = app.get_file_builders(appletid, app.id, ca, self).await {
                            let a = ApplicationReference {
                                id: app.id,
                                name: app.name.clone(),
                                app: application,
                                files: fb,
                            };
                            full_app_instance_list.push(a);
                        }
                    }
                }
            }
            html.body(|b| {
                for item in full_app_instance_list {
                    b.thematic_break(|a| a);
                    b.text(format!("Instance {}", item.name));
                    b.line_break(|a|a);
                    b.text(format!("Uses application {}", item.app.name));
                    b.line_break(|a|a);
                    for f in &item.files {
                        b.text(format!("File {}", f.0));
                        b.line_break(|a|a);
                    }
                    b.anchor(|ab| {
                        ab.text("Modify");
                        for f in &item.files {
                            ab.text(format!("File {}", f.0));
                            ab.line_break(|a|a);
                        }
                        match s.delivery {
                            crate::main_config::PageDelivery::Cgi => {
                                sget.insert("applet_data".to_string(), format!("{}", item.id));
                                sget.insert("step".to_string(), 1.to_string());
                                let a = sget
                                    .iter()
                                    .map(|a| format!("{}={}", a.0, a.1))
                                    .collect::<Vec<String>>()
                                    .join("&");
                                ab.href(format!("?{a}"));
                            }
                            crate::main_config::PageDelivery::DedicatedServer => {
                                ab.href(format!(
                                    "applet.rs?id={}&action=manage_application_instances&step=1&applet_data={}",
                                    appletid, item.id
                                ));
                            }
                        };
                        ab
                    });
                    b.line_break(|a| a);
                }
                b.thematic_break(|a| a);
                b.anchor(|ab| {
                    ab.text(format!("Create new application instance"));
                    match s.delivery {
                        crate::main_config::PageDelivery::Cgi => {
                            sget.insert("step".to_string(), 2.to_string());
                            let a = sget
                                .iter()
                                .map(|a| format!("{}={}", a.0, a.1))
                                .collect::<Vec<String>>()
                                .join("&");
                            ab.href(format!("?{a}"));
                        }
                        crate::main_config::PageDelivery::DedicatedServer => {
                            ab.href(format!("applet.rs?id={}&action=manage_application_instances&step=2", appletid));
                        }
                    };
                    ab
                });
                b.line_break(|a|a);
                backlinks(b, appletid, sget, s);
                b
            });
        }
    }

    async fn application_instance_new_file_form<
        F: FnOnce(&mut html::forms::builders::FormBuilder),
    >(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        if admin {
            if let Some(file_number) = s.get.get("file_number") {
                if let Some(application_instance_id) = s.get.get("application_instance_id") {
                    let table = ca.get_applet_specific_table_name(appletid, "file_templates");
                    let mut files = Vec::new();
                    let tfiles = self.retrieve_all_file_templates(&ca.medium, &table).await;
                    if let Some(f) = tfiles {
                        files = f;
                    }
                    html.body(|b| {
                        b.form(|fb| {
                            fb.select(|sb| {
                                sb.name("file");
                                for f in &files {
                                    sb.option(|ob| ob.value(f.id.to_string()).text(f.name.clone()));
                                }
                                sb
                            });
                            fb.line_break(|a| a);
                            fb.input(|i| {
                                i.type_("hidden")
                                    .name("applet_action")
                                    .value("manage_application_instances")
                            });
                            fb.line_break(|a| a);
                            fb.input(|i| {
                                i.type_("hidden")
                                    .name("application_instance_id")
                                    .value(application_instance_id.to_string())
                            });
                            fb.line_break(|a| a);
                            fb.input(|i| {
                                i.type_("hidden")
                                    .name("file_number")
                                    .value(file_number.to_string())
                            });
                            fb.line_break(|a| a);
                            fb.input(|i| i.type_("hidden").name("step").value("5"));
                            fb.line_break(|a| a);
                            fb.button(|b| b.text("Save"));
                            fbm(fb);
                            fb
                        })
                    });
                }
            }
        }
    }

    async fn application_instance_insert_new_file<
        F: FnOnce(&mut html::forms::builders::FormBuilder),
    >(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        if admin {
            if let Some(form) = s.post.form() {
                if let Some(ai_id) = form.get_first("application_instance_id") {
                    if let Ok(ai_id) = ai_id.parse::<i64>() {
                        if let Some(file_num) = form.get_first("file_number") {
                            if let Ok(file_num) = file_num.parse::<i64>() {
                                if let Some(file) = form.get_first("file") {
                                    if let Ok(file_template) = file.parse::<i64>() {
                                        let table = ca.get_applet_specific_table_name(
                                            appletid,
                                            "application_builder_files",
                                        );
                                        let r: Result<(), ()> = ca
                                            .medium
                                            .execute(
                                                &format!(
                                                    "INSERT INTO {table} (application_instance_id, file_number, file_template) VALUES (?, ?, ?)"
                                                ),
                                                &[
                                                    DbValue::int(ai_id),
                                                    DbValue::int(file_num),
                                                    DbValue::int(file_template),
                                                ],
                                            )
                                            .await
                                            .map_err(|_| ());
                                        match r {
                                            Ok(_) => {
                                                html.body(|b| {
                                                    b.text("Added file to application instance");
                                                    b.line_break(|a| a);
                                                    backlinks(b, appletid, sget, s);
                                                    b
                                                });
                                            }
                                            Err(_) => {
                                                html.body(|b| {
                                                    b.text("Failed to add file to application instance");
                                                    b.line_break(|a| a);
                                                    backlinks(b, appletid, sget, s);
                                                    b
                                                });
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }

    async fn manage_application_instances<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        admin: bool,
        mut sget: HashMap<String, String>,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        let steps = s
            .post
            .form()
            .and_then(|f| f.get_first("step").map(|a| a.to_string()))
            .or(s.get.get("step").map(|a| a.clone()));
        let step = steps
            .map(|a| a.parse::<usize>().ok())
            .flatten()
            .unwrap_or(0);
        match step {
            1 => {
                self.view_specific_application_instance(
                    admin, sget, html, appletid, userid, ca, s, fbm,
                )
                .await;
            }
            2 => {
                self.create_application_instance_form(
                    admin, sget, html, appletid, userid, ca, s, fbm,
                )
                .await;
            }
            3 => {
                self.submit_new_application_instance_form(
                    admin, sget, html, appletid, userid, ca, s,
                )
                .await;
            }
            4 => {
                self.application_instance_new_file_form(
                    admin, sget, html, appletid, userid, ca, s, fbm,
                )
                .await;
            }
            5 => {
                self.application_instance_insert_new_file(
                    admin, sget, html, appletid, userid, ca, s, fbm,
                )
                .await;
            }
            _ => {
                self.show_application_instance_list(admin, sget, html, appletid, userid, ca, s)
                    .await;
            }
        }
    }
}

impl super::AppletTrait for Ev1 {
    fn name(&self) -> &str {
        "desfire_ev1"
    }

    fn admin_groups(&self) -> Vec<&str> {
        vec!["admin"]
    }

    fn groups(&self) -> Vec<&str> {
        vec!["admin", "manager"]
    }

    fn html_form<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        html: &mut html::root::builders::HtmlBuilder,
        fbm: F,
    ) {
        html.body(|b| {
            b.form(|f| {
                f.text("Name of main table");
                f.line_break(|a| a);
                f.input(|i| i.name("table_name"));
                f.line_break(|a| a);
                f.button(|b| b.text("Finish"));
                fbm(f);
                f
            })
        });
    }

    fn apply_form_data(&mut self, data: url_encoded_data::UrlEncodedData) {
        if let Some(t) = data.get_first("table_name") {
            // This value is attacker supplied and this codebase names tables by interpolating
            // into sql. Nothing reads `table_name` today, which is exactly why it is
            // constrained now: the day someone wires it into `get_applet_specific_table_name`
            // or a `format!` query, an unvalidated value here becomes an injection point.
            // Identifiers are restricted to the shape the generated table names already use.
            let valid = !t.is_empty()
                && t.len() <= 64
                && t.chars().all(|c| c.is_ascii_alphanumeric() || c == '_');
            if valid {
                self.table_name = t.to_string();
            } else {
                service::log::error!("Refusing a table name that is not a plain identifier");
            }
        }
    }

    fn table_setup(&self) -> Vec<AppletTable> {
        vec![
            AppletTable {
                name: "applications".to_string(),
                fields: vec![(
                    "v1".to_string(),
                    AppletTableField {
                        ty: FieldType::Integer,
                        primary_key: false,
                        default: None,
                    },
                )],
            },
            AppletTable {
                name: "application_builder".to_string(),
                fields: vec![
                    (
                        "id".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: true,
                            default: None,
                        },
                    ),
                    (
                        "name".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "card_application_aid".to_string(),
                        AppletTableField {
                            ty: FieldType::Blob,
                            primary_key: false,
                            default: None,
                        },
                    ),
                ],
            },
            AppletTable {
                name: "application_builder_files".to_string(),
                fields: vec![
                    (
                        "id".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: true,
                            default: None,
                        },
                    ),
                    (
                        "application_instance_id".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "file_number".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "file_template".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                ],
            },
            AppletTable {
                name: "file_templates".to_string(),
                fields: vec![
                    (
                        "id".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: true,
                            default: None,
                        },
                    ),
                    (
                        "name".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "definition".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                ],
            },
            AppletTable {
                name: "card_keys".to_string(),
                fields: vec![
                    (
                        "id".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: true,
                            default: None,
                        },
                    ),
                    (
                        "key".to_string(),
                        AppletTableField {
                            ty: FieldType::Blob,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "auth".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "keytype".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "name".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                ],
            },
            AppletTable {
                name: "card_key_policies".to_string(),
                fields: vec![
                    (
                        "id".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: true,
                            default: None,
                        },
                    ),
                    (
                        "mode".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "version".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                ],
            },
            AppletTable {
                name: "cards".to_string(),
                fields: vec![
                    (
                        "uid".to_string(),
                        AppletTableField {
                            ty: FieldType::Blob,
                            primary_key: true,
                            default: None,
                        },
                    ),
                    (
                        "name".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "status".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "created".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "revoked".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                ],
            },
            AppletTable {
                name: "card_applications".to_string(),
                fields: vec![
                    (
                        "aid".to_string(),
                        AppletTableField {
                            ty: FieldType::Blob,
                            primary_key: true,
                            default: None,
                        },
                    ),
                    (
                        "name".to_string(),
                        AppletTableField {
                            ty: FieldType::Text,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key0".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key1".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key2".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key3".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key4".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key5".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key6".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key7".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key8".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key9".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key10".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key11".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key12".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key13".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                    (
                        "key14".to_string(),
                        AppletTableField {
                            ty: FieldType::Integer,
                            primary_key: false,
                            default: None,
                        },
                    ),
                ],
            },
        ]
    }

    fn api_calls(&self) -> cert_common::api::AppletCalls {
        cert_common::api::AppletCalls {
            calls: vec!["test".to_string()],
        }
    }

    async fn api_call(
        &self,
        call: &str,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
    ) -> String {
        let mut admin = false;
        if ca.is_admin_for_applet(appletid, userid).await {
            admin = true;
        }
        match call {
            "test" => String::new(),
            _ => String::new(),
        }
    }

    async fn run_applet<F: FnOnce(&mut html::forms::builders::FormBuilder)>(
        &self,
        html: &mut html::root::builders::HtmlBuilder,
        appletid: i64,
        userid: i64,
        ca: &mut Ca,
        s: &crate::utility::WebPageContext,
        fbm: F,
    ) {
        let mut admin = false;
        if ca.is_admin_for_applet(appletid, userid).await {
            admin = true;
        }
        let mut sget = s.get.clone();
        let action = s.get.get("applet_action").map(|a| a.clone()).or(s
            .post
            .form()
            .and_then(|f| f.get_first("applet_action").map(|a| a.to_string())));
        match action.as_deref() {
            Some("manage_users") => {
                self.manage_users(admin, sget, html, appletid, userid, ca, s)
                    .await;
            }
            Some("manage_applications") => {
                self.manage_applications(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            Some("manage_keys") => {
                self.manage_keys(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            Some("manage_file_templates") => {
                self.manage_file_templates(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            Some("manage_cards") => {
                self.manage_cards(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            Some("manage_application_instances") => {
                self.manage_application_instances(admin, sget, html, appletid, userid, ca, s, fbm)
                    .await;
            }
            _ => {
                html.body(|b| {
                    b.text("This is the desvfire ev1 applet");
                    b.line_break(|a| a);

                    if admin {
                        b.text("You are admin over this applet");
                        b.line_break(|a| a);
                        b.anchor(|ab| {
                            ab.text("Modify users");
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert(
                                        "applet_action".to_string(),
                                        "manage_users".to_string(),
                                    );
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!(
                                        "applet.rs?id={}&applet_action=manage_users",
                                        appletid
                                    ));
                                }
                            };
                            ab
                        });
                        b.line_break(|a| a);
                        b.anchor(|ab| {
                            ab.text("Modify applications");
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert(
                                        "applet_action".to_string(),
                                        "manage_applications".to_string(),
                                    );
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!(
                                        "applet.rs?id={}&applet_action=manage_applications",
                                        appletid
                                    ));
                                }
                            };
                            ab
                        });
                        b.line_break(|a| a);
                        b.anchor(|ab| {
                            ab.text("Modify application keys");
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert(
                                        "applet_action".to_string(),
                                        "manage_keys".to_string(),
                                    );
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!(
                                        "applet.rs?id={}&applet_action=manage_keys",
                                        appletid
                                    ));
                                }
                            };
                            ab
                        });
                        b.line_break(|a| a);
                        b.anchor(|ab| {
                            ab.text("Modify cards");
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert(
                                        "applet_action".to_string(),
                                        "manage_cards".to_string(),
                                    );
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!(
                                        "applet.rs?id={}&applet_action=manage_cards",
                                        appletid
                                    ));
                                }
                            };
                            ab
                        });
                        b.line_break(|a| a);
                        b.anchor(|ab| {
                            ab.text("Modify file templates");
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert(
                                        "applet_action".to_string(),
                                        "manage_file_templates".to_string(),
                                    );
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!(
                                        "applet.rs?id={}&applet_action=manage_file_templates",
                                        appletid
                                    ));
                                }
                            };
                            ab
                        });
                        b.line_break(|a| a);
                        b.anchor(|ab| {
                            ab.text("Modify application instances");
                            match s.delivery {
                                crate::main_config::PageDelivery::Cgi => {
                                    sget.insert(
                                        "applet_action".to_string(),
                                        "manage_application_instances".to_string(),
                                    );
                                    let a = sget
                                        .iter()
                                        .map(|a| format!("{}={}", a.0, a.1))
                                        .collect::<Vec<String>>()
                                        .join("&");
                                    ab.href(format!("?{a}"));
                                }
                                crate::main_config::PageDelivery::DedicatedServer => {
                                    ab.href(format!(
                                        "applet.rs?id={}&applet_action=manage_application_instances",
                                        appletid
                                    ));
                                }
                            };
                            ab
                        });
                        b.line_break(|a| a);
                    }
                    b.anchor(|ab| {
                        ab.text("Back to main page");
                        ab.href("?");
                        ab
                    });
                    b
                });
            }
        }
    }
}

#[cfg(test)]
/// Tests for how card key material is kept in the authority database.
///
/// The property that matters is that the stored bytes are not the key, and that a wrapped
/// value cannot be replayed into a different applet or a different authority.
mod card_key_storage_tests {
    use super::{card_key_length, is_legacy_key_type, unwrap_card_key, wrap_card_key};

    /// The authority's admin access secret stands in for the real one.
    const SECRET: &[u8] = b"test-authority-admin-access-secret";
    const TABLE: &str = "applet_3_card_keys";

    #[test]
    fn a_wrapped_key_round_trips() {
        let key: Vec<u8> = (0..16u8).collect();
        let stored = wrap_card_key(SECRET, TABLE, &key);
        assert_eq!(unwrap_card_key(SECRET, TABLE, &stored, false).unwrap(), key);
    }

    #[test]
    fn the_stored_form_is_not_the_key() {
        let key: Vec<u8> = (0..24u8).collect();
        let stored = wrap_card_key(SECRET, TABLE, &key);
        assert_ne!(stored, key, "key material must not be stored verbatim");
        assert!(
            !stored.windows(key.len()).any(|w| w == key),
            "the key must not appear inside the stored value"
        );
    }

    #[test]
    fn wrapping_the_same_key_twice_does_not_repeat() {
        let key: Vec<u8> = (0..16u8).collect();
        assert_ne!(
            wrap_card_key(SECRET, TABLE, &key),
            wrap_card_key(SECRET, TABLE, &key),
            "a stored key must not be recognisable across rows"
        );
    }

    #[test]
    fn a_key_cannot_be_moved_to_another_applet() {
        let key: Vec<u8> = (0..16u8).collect();
        let stored = wrap_card_key(SECRET, "applet_3_card_keys", &key);
        assert!(
            unwrap_card_key(SECRET, "applet_9_card_keys", &stored, false).is_err(),
            "a wrapped key was accepted under a different applet's table"
        );
    }

    #[test]
    fn a_key_cannot_be_read_without_the_authority_secret() {
        let key: Vec<u8> = (0..16u8).collect();
        let stored = wrap_card_key(SECRET, TABLE, &key);
        assert!(unwrap_card_key(b"some-other-secret", TABLE, &stored, false).is_err());
    }

    #[test]
    fn a_tampered_stored_key_is_rejected() {
        let key: Vec<u8> = (0..16u8).collect();
        let mut stored = wrap_card_key(SECRET, TABLE, &key);
        let last = stored.len() - 1;
        stored[last] ^= 0xff;
        assert!(
            unwrap_card_key(SECRET, TABLE, &stored, false).is_err(),
            "a modified envelope must not decrypt"
        );
    }

    #[test]
    fn keys_stored_before_wrapping_are_still_readable() {
        // Rows written by an earlier version hold the raw bytes, and an upgraded
        // installation must not lose them.
        let legacy: Vec<u8> = (0..16u8).collect();
        assert_eq!(
            unwrap_card_key(SECRET, TABLE, &legacy, false).unwrap(),
            legacy
        );
    }

    #[test]
    fn stripping_the_envelope_is_refused_once_wrapping_is_mandatory() {
        // The lenient path above is also the way an attacker with database write access
        // swaps a real key for one they know: delete the envelope and no integrity check
        // is left. Turning the flag closes that, and a genuine wrapped row still opens.
        let attacker_known: Vec<u8> = vec![0u8; 16];
        assert!(unwrap_card_key(SECRET, TABLE, &attacker_known, true).is_err());

        let key: Vec<u8> = (0..16u8).collect();
        let stored = wrap_card_key(SECRET, TABLE, &key);
        assert_eq!(unwrap_card_key(SECRET, TABLE, &stored, true).unwrap(), key);
    }

    #[test]
    fn only_adequate_key_types_can_be_created() {
        assert_eq!(card_key_length("AES"), Some(16));
        assert_eq!(card_key_length("TKTDES"), Some(24));
        // Single des and two key triple des are brute forceable or downgradeable, and
        // anything else used to fall through to a zero length key.
        assert_eq!(card_key_length("DES"), None);
        assert_eq!(card_key_length("TWO_KEY_THREEDES"), None);
        assert_eq!(card_key_length("TDES"), None);
        assert_eq!(card_key_length(""), None);
        assert_eq!(card_key_length("AES-256"), None);
    }

    #[test]
    fn legacy_types_are_still_recognised_so_they_can_be_flagged() {
        assert!(is_legacy_key_type("DES"));
        assert!(is_legacy_key_type("TWO_KEY_THREEDES"));
        assert!(!is_legacy_key_type("AES"));
        assert!(!is_legacy_key_type("TKTDES"));
    }
}
