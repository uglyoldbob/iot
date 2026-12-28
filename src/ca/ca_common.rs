//! Common code for a certificate authority, used from both using the certificate authority and constructing a certificate authority.

use std::collections::HashMap;
use std::collections::HashSet;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::Arc;

#[cfg(feature = "sqlite")]
use async_sqlite::rusqlite::ToSql;
use cert_common::oid::*;
use cert_common::pkcs12::ProtectedPkcs12;
use cert_common::CertificateSigningMethod;
use cert_common::HttpsSigningMethod;
use cert_common::SshSigningMethod;
use chrono::Datelike;
use chrono::Timelike;
use der::asn1::UtcTime;
use der::Decode;
use ocsp::response::RevokedInfo;
use rcgen::SigningKey;
use rustls_pki_types::pem::PemObject;
use serde::ser::SerializeStructVariant;
use serde::Serialize;
use tokio_rustls::rustls::pki_types;
use x509_cert::ext::pkix::AccessDescription;
use zeroize::Zeroizing;

use crate::applets::AppletTrait;
use crate::hsm2::KeyPairTrait;
use crate::hsm2::SecurityModule;
use crate::hsm2::SecurityModuleTrait;
use crate::hsm2::Ssm;
use crate::main_config::DatabaseSettings;
use crate::main_config::GeneralSettings;
use crate::main_config::SecurityModuleConfiguration;
use crate::MainConfiguration;
use cert_common::pkcs12::BagAttribute;

/// Get the list of sqlite files from the base filename for a sqlite database
#[cfg(feature = "sqlite")]
pub fn get_sqlite_paths(p: &std::path::PathBuf) -> Vec<std::path::PathBuf> {
    let name = p.file_name().unwrap().to_owned();
    let mut p2 = p.clone();
    p2.pop();
    vec![
        p.to_owned(),
        p2.join(format!("{}-shm", name.to_str().unwrap())),
        p2.join(format!("{}-wal", name.to_str().unwrap())),
    ]
}

/// A type that allows the user to enter a smart card pin, twice for verification
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct SmartCardPin2(String, String);

impl userprompt::EguiPrompting for SmartCardPin2 {
    fn build_gui(
        &mut self,
        ui: &mut egui::Ui,
        name: Option<&str>,
        comment: Option<&str>,
    ) -> Result<(), String> {
        if let Some(comment) = comment {
            ui.label(comment);
        }
        if let Some(n) = name {
            ui.label(n);
        }
        let p: &mut String = &mut self.0;
        let pe = egui::TextEdit::singleline(p).password(true);
        ui.add(pe);
        let p: &mut String = &mut self.1;
        let pe = egui::TextEdit::singleline(p).password(true);
        ui.add(pe);
        self.check(name)
    }

    fn check(&self, name: Option<&str>) -> Result<(), String> {
        if !self.0.is_empty() && self.0 == self.1 {
            let pinlen = self.0.chars().count();
            if pinlen < 6 {
                return Err(format!("{} pin is too short", name.unwrap_or("")));
            }
            if pinlen > 8 {
                return Err(format!("{} pin is too long", name.unwrap_or("")));
            }
            for c in self.0.chars() {
                if !c.is_numeric() {
                    return Err(format!("{} pin is invalid", name.unwrap_or("")));
                }
            }
            Ok(())
        } else {
            Err(format!("{} password does not match", name.unwrap_or("")))
        }
    }
}

impl userprompt::Prompting for SmartCardPin2 {
    fn prompt(name: Option<&str>, comment: Option<&str>) -> Result<Self, userprompt::Error> {
        use std::io::Write;
        let mut buffer;
        'prompt: loop {
            if let Some(n) = name {
                print!("{}:Enter pin (6-8 nummbers):", n);
            } else {
                print!("Enter pin (6-8 nummbers):");
            }
            std::io::stdout().flush().unwrap();
            buffer = rpassword::read_password().unwrap();
            for c in buffer.chars() {
                if !c.is_numeric() {
                    println!("Not a valid pin");
                    continue 'prompt;
                }
            }
            let pinlen = buffer.chars().count();
            if pinlen < 6 {
                println!("Pin is too short");
                continue 'prompt;
            }
            if pinlen > 8 {
                println!("Pin is too long");
                continue 'prompt;
            }
            if let Some(n) = name {
                print!("{}: Enter pin again:", n);
            } else {
                print!("Enter pin again: ");
            }
            std::io::stdout().flush().unwrap();
            let buf2 = rpassword::read_password().unwrap();
            if buffer == buf2 {
                break;
            }
            println!("Pins do not match, try again");
        }
        Ok(Self(buffer.clone(), buffer))
    }
}

impl From<&str> for SmartCardPin2 {
    fn from(value: &str) -> Self {
        Self(value.to_string(), value.to_string())
    }
}

impl std::fmt::Display for SmartCardPin2 {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

/// The kinds of tokens that can exist for certificates generated
#[derive(
    Clone,
    Debug,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
)]
pub enum CertificateTypeAnswers {
    #[PromptComment = "A soft certificate, password protected, the password is not stored anywhere"]
    /// A certificate represented by a regular protected p12 document, secured by a password
    Soft {
        #[PromptComment = "The password to protect the soft administrator certificate"]
        password: userprompt::Password2,
    },
    #[PromptComment = "The certificate is stored by an external device"]
    External,
}

impl Default for CertificateTypeAnswers {
    fn default() -> Self {
        Self::Soft {
            password: userprompt::Password2::default(),
        }
    }
}

/// The kinds of tokens that can exist for certificates generated
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub enum CertificateType {
    /// A certificate represented by a regular protected p12 document, secured by a password
    Soft(String),
    /// The certificate private key is held by an external device
    External,
}

impl From<CertificateTypeAnswers> for CertificateType {
    fn from(value: CertificateTypeAnswers) -> Self {
        match value {
            CertificateTypeAnswers::Soft { password } => Self::Soft(password.to_string()),
            CertificateTypeAnswers::External => Self::External,
        }
    }
}

/// The items used to configure a standalone certificate authority, typically used as part of a large pki installation.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct StandaloneCaConfiguration {
    /// The settings specified to run the ca service
    pub service: Option<crate::main_config::ServerConfiguration>,
    /// The desired minimum debug level
    pub debug_level: Option<service::LogLevel>,
    /// security module configuration
    pub security_module: SecurityModuleConfiguration,
    /// The signing method for the certificate authority
    pub sign_method: CertificateSigningMethod,
    /// Where to store the certificate authority
    pub path: CaCertificateStorageBuilder,
    /// Does this authority have a superior authority?
    pub inferior_to: Option<String>,
    /// The common name of the certificate authority
    pub common_name: String,
    /// The number of days the certificate authority should be good for.
    pub days: u32,
    /// The maximum chain length for a chain of certificate authorities.
    pub chain_length: u8,
    /// The password required in order to download the admin certificate over the web
    pub admin_access_password: String,
    /// The certificate type for the admin cert
    pub admin_cert: CertificateType,
    /// Is a signature required for ocsp requests?
    pub ocsp_signature: bool,
    /// The name of the ca instance
    pub name: String,
    /// The pki name to use, must be blank or end with /
    pub pki_name: String,
    /// The public name of the service, contains example.com/asdf for the example
    pub public_names: Vec<ComplexName>,
    /// The optional proxy configuration
    pub proxy_config: Option<ProxyConfig>,
    /// Is tpm2 hardware required to setup the pki?
    #[cfg(feature = "tpm2")]
    pub tpm2_required: bool,
    /// General settings
    pub general: GeneralSettings,
}

impl StandaloneCaConfiguration {
    /// Set the log level
    pub fn set_log_level(&self) {
        service::log::set_max_level(
            self.debug_level
                .as_ref()
                .unwrap_or(&service::LogLevel::Trace)
                .level_filter(),
        );
    }

    /// Build a Self using answers and the containing pki_name, which must be blank or end with /
    fn from(value: &StandaloneCaConfigurationAnswers, pki_name: String) -> Self {
        Self {
            general: value.general.clone(),
            proxy_config: value.proxy_config.clone(),
            debug_level: Some(value.debug_level.clone()),
            service: value.service.clone().map(|a| a.into()),
            security_module: value.security_module.clone(),
            sign_method: value.sign_method,
            path: value.path.clone().into(),
            inferior_to: value.inferior_to.clone(),
            common_name: value.common_name.clone(),
            days: value.days,
            chain_length: value.chain_length,
            admin_access_password: value.admin_access_password.to_string(),
            admin_cert: value.admin_cert.clone().into(),
            ocsp_signature: value.ocsp_signature,
            name: value.name.clone(),
            pki_name: pki_name.clone(),
            public_names: value.public_names.clone(),
            #[cfg(feature = "tpm2")]
            tpm2_required: value.tpm2_required,
        }
    }
}

impl StandaloneCaConfiguration {
    ///Get a CaConfiguration from a StandaloneCaConfiguration
    /// # Arguments
    /// * name - The name of the ca for pki purposes
    /// * settings - The application settings
    pub fn get_ca(&self, settings: &MainConfiguration) -> CaConfiguration {
        let mut full_name = self.name.clone();
        if !full_name.ends_with('/') && !full_name.is_empty() {
            full_name.push('/');
        }
        let public_names = &self.public_names;
        let san: Vec<String> = public_names.iter().map(|n| n.domain.clone()).collect();
        let http_port = self.proxy_config.as_ref().map(|pc| pc.http_port).flatten();
        let https_port = self.proxy_config.as_ref().map(|pc| pc.https_port).flatten();
        let proxy = if !public_names.is_empty() {
            Some(public_names[0].subdomain.to_owned())
        } else {
            None
        };
        let (http, https) = match &settings.pki {
            PkiConfigurationEnum::Pki(pki_configuration) => (
                pki_configuration.service.http.clone(),
                pki_configuration.service.https.clone(),
            ),
            PkiConfigurationEnum::AddedCa(local_ca_configuration) => (None, None),
            PkiConfigurationEnum::Ca(standalone_ca_configuration) => standalone_ca_configuration
                .service
                .as_ref()
                .map(|service| (service.http.clone(), service.https.clone()))
                .unwrap_or((None, None)),
        };
        let service = match &settings.pki {
            PkiConfigurationEnum::Pki(pki_configuration) => Some(&pki_configuration.service),
            PkiConfigurationEnum::AddedCa(local_ca_configuration) => unimplemented!(),
            PkiConfigurationEnum::Ca(standalone_ca_configuration) => {
                standalone_ca_configuration.service.as_ref()
            }
        };
        CaConfiguration {
            public_names: public_names.clone(),
            database: service.map(|s| s.database.clone()).flatten(),
            http,
            https,
            general: settings.pki.get_general_settings(),
            sign_method: self.sign_method,
            path: self.path.clone(),
            inferior_to: self.inferior_to.clone(),
            san,
            common_name: self.common_name.clone(),
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.clone(),
            admin_cert: self.admin_cert.clone(),
            ocsp_signature: self.ocsp_signature,
            http_port,
            https_port,
            proxy,
            pki_name: Some(format!("{}{}", self.pki_name, full_name)),
            debug_level: self.debug_level.clone(),
            security_config: Some(self.security_module.clone()),
            #[cfg(feature = "tpm2")]
            tpm2_required: self.tpm2_required,
        }
    }
}

/// The items used to configure a standalone certificate authority, typically used as part of a large pki installation.
#[derive(
    Clone,
    Debug,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
)]
pub struct StandaloneCaConfigurationAnswers {
    #[PromptComment = "The security module configuration"]
    /// security module configuration
    pub security_module: SecurityModuleConfiguration,
    /// The settings specified to run the ca service
    #[PromptComment = "Settings for the service"]
    pub service: Option<crate::main_config::ServerConfigurationAnswers>,
    #[PromptComment = "Settings for the database"]
    /// Optional settings for the mysql database
    pub database: Option<DatabaseSettings>,
    #[PromptComment = "The public name of the service, such as example.com/asdf"]
    /// The public name of the service, contains example.com/asdf for the example
    pub public_names: Vec<ComplexName>,
    #[PromptComment = "The optional proxy port configuration"]
    /// The optional proxy configuration
    pub proxy_config: Option<ProxyConfig>,
    #[PromptComment = "An optional list of custom client certificates to load"]
    /// Settings for client certificates
    pub client_certs: Option<Vec<userprompt::FileOpen>>,
    #[PromptComment = "The desired level for logging"]
    /// The desired minimum debug level
    pub debug_level: service::LogLevel,
    #[PromptComment = "Should a trusted platform module version 2 be required?"]
    /// Is tpm2 hardware required to setup the pki?
    #[cfg(feature = "tpm2")]
    pub tpm2_required: bool,
    #[PromptComment = "The signing method for this authority"]
    /// The signing method for the certificate authority
    pub sign_method: CertificateSigningMethod,
    #[PromptComment = "Where the authority should be stored"]
    /// Where to store the certificate authority
    pub path: CaCertificateStorageBuilderAnswers,
    #[PromptComment = "Does this authority have a superior authority?"]
    /// Does this authority have a superior authority?
    pub inferior_to: Option<String>,
    #[PromptComment = "The common name of the authority"]
    /// The common name of the certificate authority
    pub common_name: String,
    #[PromptComment = "The number of days the authority is good for"]
    /// The number of days the certificate authority should be good for.
    pub days: u32,
    #[PromptComment = "The maximum chain length for the authority, used when creating more authorities"]
    /// The maximum chain length for a chain of certificate authorities.
    pub chain_length: u8,
    #[PromptComment = "The password required to download the admin certificate"]
    /// The password required in order to download the admin certificate over the web
    pub admin_access_password: userprompt::Password2,
    #[PromptComment = "The certificate type for the administrator certificate"]
    /// The certificate type for the admin cert
    pub admin_cert: CertificateTypeAnswers,
    #[PromptComment = "Is a signature required for ocsp requests?"]
    /// Is a signature required for ocsp requests?
    pub ocsp_signature: bool,
    #[PromptComment = "The name of the authority instance"]
    /// The name of the ca instance
    pub name: String,
    #[PromptComment = "The general settings"]
    /// General settings
    pub general: GeneralSettings,
}

impl Default for StandaloneCaConfigurationAnswers {
    fn default() -> Self {
        Self::new()
    }
}

impl StandaloneCaConfigurationAnswers {
    /// Construct a blank Self.
    pub fn new() -> Self {
        Self {
            general: GeneralSettings::default(),
            security_module: SecurityModuleConfiguration::default(),
            client_certs: None,
            database: None,
            public_names: Vec::new(),
            proxy_config: None,
            debug_level: service::LogLevel::Warning,
            #[cfg(feature = "tpm2")]
            tpm2_required: false,
            service: Default::default(),
            sign_method: CertificateSigningMethod::Https(HttpsSigningMethod::RsaSha256),
            path: CaCertificateStorageBuilderAnswers::Nowhere,
            inferior_to: None,
            common_name: "".to_string(),
            days: 1,
            chain_length: 0,
            admin_access_password: userprompt::Password2::new("".to_string()),
            admin_cert: Default::default(),
            ocsp_signature: false,
            name: String::new(),
        }
    }

    /// Convert to a local ca configuration
    pub fn to_local(&self) -> LocalCaConfigurationAnswers {
        LocalCaConfigurationAnswers {
            security_module: self.security_module.clone(),
            sign_method: self.sign_method,
            path: self.path.clone(),
            inferior_to: self.inferior_to.clone(),
            common_name: self.common_name.clone(),
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.clone(),
            admin_cert: self.admin_cert.clone(),
            ocsp_signature: self.ocsp_signature,
        }
    }

    ///Get a Caconfiguration for editing
    pub fn get_editable_ca(&self) -> CaConfigurationAnswers {
        CaConfigurationAnswers {
            security_module: self.security_module.clone(),
            sign_method: self.sign_method,
            path: self.path.clone(),
            inferior_to: self.inferior_to.clone(),
            san: Vec::new(),
            common_name: self.common_name.clone(),
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.clone(),
            admin_cert: self.admin_cert.clone(),
            ocsp_signature: self.ocsp_signature,
            http_port: None,
            https_port: None,
            proxy: None,
            pki_name: None,
        }
    }

    ///Get a CaConfiguration from a LocalCaConfiguration
    /// #Arguments
    /// * name - The name of the ca for pki purposes
    /// * settings - The application settings
    pub fn get_ca(&self, settings: &MainConfiguration) -> CaConfigurationAnswers {
        let mut full_name = self.name.clone();
        if !full_name.ends_with('/') && !full_name.is_empty() {
            full_name.push('/');
        }
        let san: Vec<String> = self.public_names.iter().map(|n| n.domain.clone()).collect();
        let http_port = self
            .proxy_config
            .as_ref()
            .and_then(|a| a.http_port)
            .or_else(|| settings.get_http_port());
        let https_port = self
            .proxy_config
            .as_ref()
            .and_then(|a| a.https_port)
            .or_else(|| settings.get_https_port());
        CaConfigurationAnswers {
            security_module: self.security_module.clone(),
            sign_method: self.sign_method,
            path: self.path.clone(),
            inferior_to: self.inferior_to.clone(),
            san,
            common_name: self.common_name.clone(),
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.clone(),
            admin_cert: self.admin_cert.clone(),
            ocsp_signature: self.ocsp_signature,
            http_port,
            https_port,
            //A standalone ca does not require a public name
            proxy: self.public_names.first().map(|n| n.subdomain.to_owned()),
            pki_name: Some(format!("pki/{}", full_name)),
        }
    }
}

/// The items used to configure a local certificate authority in a pki configuration
#[derive(
    Clone,
    Debug,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
)]
pub struct LocalCaConfigurationAnswers {
    #[PromptComment = "The security module configuration"]
    /// security module configuration
    pub security_module: SecurityModuleConfiguration,
    #[PromptComment = "The signing method used by the authority"]
    /// The signing method for the certificate authority
    pub sign_method: CertificateSigningMethod,
    #[PromptComment = "Where to store the certificate authority"]
    /// Where to store the certificate authority
    pub path: CaCertificateStorageBuilderAnswers,
    #[PromptComment = "Does this have an authority that is superior to it?"]
    /// Does this authority have a superior authority?
    pub inferior_to: Option<String>,
    #[PromptComment = "The common name of the certificate authority"]
    /// The common name of the certificate authority
    pub common_name: String,
    #[PromptComment = "The number of days the authority is good for"]
    /// The number of days the certificate authority should be good for.
    pub days: u32,
    #[PromptComment = "The maximum chain length for the authority, used when creating other authorities"]
    /// The maximum chain length for a chain of certificate authorities.
    pub chain_length: u8,
    #[PromptComment = "The password required to download the administrator certificate"]
    /// The password required in order to download the admin certificate over the web
    pub admin_access_password: userprompt::Password2,
    #[PromptComment = "The certificate type for the administrator certificate"]
    /// The certificate type for the admin cert
    pub admin_cert: CertificateTypeAnswers,
    #[PromptComment = "Is a signature required for ocsp requests?"]
    /// Is a signature required for ocsp requests?
    pub ocsp_signature: bool,
}

impl Default for LocalCaConfigurationAnswers {
    fn default() -> Self {
        Self::new()
    }
}

impl LocalCaConfigurationAnswers {
    /// Construct a blank Self.
    pub fn new() -> Self {
        Self {
            security_module: Default::default(),
            sign_method: CertificateSigningMethod::Https(HttpsSigningMethod::RsaSha256),
            path: CaCertificateStorageBuilderAnswers::Nowhere,
            inferior_to: None,
            common_name: "".to_string(),
            days: 1,
            chain_length: 0,
            admin_access_password: userprompt::Password2::new("".to_string()),
            admin_cert: Default::default(),
            ocsp_signature: false,
        }
    }

    /// Convert into a LocalCaConfiguration
    pub fn into_local_config(self) -> LocalCaConfiguration {
        LocalCaConfiguration {
            security_module: self.security_module,
            sign_method: self.sign_method,
            path: self.path.into(),
            inferior_to: self.inferior_to,
            common_name: self.common_name,
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.to_string(),
            admin_cert: self.admin_cert.into(),
            ocsp_password: String::new(),
            root_password: String::new(),
            ocsp_signature: self.ocsp_signature,
            pki_name: String::new(),
        }
    }

    ///Get a Caconfiguration for editing
    pub fn get_editable_ca(&self) -> CaConfigurationAnswers {
        CaConfigurationAnswers {
            security_module: self.security_module.clone(),
            sign_method: self.sign_method,
            path: self.path.clone(),
            inferior_to: self.inferior_to.clone(),
            san: Vec::new(),
            common_name: self.common_name.clone(),
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.clone(),
            admin_cert: self.admin_cert.clone(),
            ocsp_signature: self.ocsp_signature,
            http_port: None,
            https_port: None,
            proxy: None,
            pki_name: None,
        }
    }
}

/// The items used to configure a remote certificate authority in a pki configuration
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct RemoteCaConfiguration {
    /// The url for the remote ca server
    pub url: String,
}

/// The items used to configure a local certificate authority in a pki configuration
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct LocalCaConfiguration {
    /// security module configuration
    pub security_module: SecurityModuleConfiguration,
    /// The signing method for the certificate authority
    pub sign_method: CertificateSigningMethod,
    /// Where to store the certificate authority
    pub path: CaCertificateStorageBuilder,
    /// Does this authority have a superior authority?
    pub inferior_to: Option<String>,
    /// The common name of the certificate authority
    pub common_name: String,
    /// The number of days the certificate authority should be good for.
    pub days: u32,
    /// The maximum chain length for a chain of certificate authorities.
    pub chain_length: u8,
    /// The password required in order to download the admin certificate over the web
    pub admin_access_password: String,
    /// The certificate type for the admin cert
    pub admin_cert: CertificateType,
    /// The password to protect the ocsp p12 certificate document.
    pub ocsp_password: String,
    /// The password to protect the root p12 certificate document.
    pub root_password: String,
    /// Is a signature required for ocsp requests?
    pub ocsp_signature: bool,
    /// The name of the pki this ca belongs to, must be blank or end with a /
    pub pki_name: String,
}

impl LocalCaConfigurationAnswers {
    fn into_config(self, pki_config: &PkiConfigurationAnswers) -> LocalCaConfiguration {
        LocalCaConfiguration {
            security_module: self.security_module,
            sign_method: self.sign_method,
            path: self.path.into(),
            inferior_to: self.inferior_to,
            common_name: self.common_name,
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.to_string(),
            admin_cert: self.admin_cert.into(),
            ocsp_password: crate::utility::generate_password(32),
            root_password: crate::utility::generate_password(32),
            ocsp_signature: self.ocsp_signature,
            pki_name: pki_config.pki_name.clone(),
        }
    }
}

impl LocalCaConfiguration {
    ///Get a CaConfiguration from a LocalCaConfiguration
    /// #Arguments
    /// * name - The name of the ca for pki purposes
    /// * settings - The application settings
    pub fn get_ca(&self, name: &str, settings: &MainConfiguration) -> CaConfiguration {
        let mut full_name = name.to_string();
        if !full_name.ends_with('/') && !full_name.is_empty() {
            full_name.push('/');
        }
        CaConfiguration {
            public_names: Vec::new(),
            database: None,
            http: None,
            https: None,
            general: settings.pki.get_general_settings(),
            sign_method: self.sign_method,
            path: self.path.clone(),
            inferior_to: self.inferior_to.clone(),
            san: Vec::new(),
            common_name: self.common_name.clone(),
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.clone(),
            admin_cert: self.admin_cert.clone(),
            ocsp_signature: self.ocsp_signature,
            http_port: None,
            https_port: None,
            proxy: None,
            pki_name: Some(format!("{}{}", self.pki_name, full_name)),
            debug_level: None,
            security_config: None,
            #[cfg(feature = "tpm2")]
            tpm2_required: false,
        }
    }
}

/// The items used to configure a certificate authority
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct CaConfiguration {
    /// General settings
    pub general: Option<crate::main_config::GeneralSettings>,
    /// Settings for the database
    pub database: Option<crate::main_config::DatabaseSettings>,
    /// The public name of the service, contains example.com/asdf for the example
    pub public_names: Vec<ComplexName>,
    /// Settings for the http server
    pub http: Option<crate::main_config::HttpSettings>,
    /// Settings for the https server
    pub https: Option<crate::main_config::HttpsSettings>,
    /// The signing method for the certificate authority
    pub sign_method: CertificateSigningMethod,
    /// Where to store the certificate authority
    pub path: CaCertificateStorageBuilder,
    /// Does this authority have a superior authority?
    pub inferior_to: Option<String>,
    /// The subject alternate names for the certificate authority.
    pub san: Vec<String>,
    /// The common name of the certificate authority
    pub common_name: String,
    /// The number of days the certificate authority should be good for.
    pub days: u32,
    /// The maximum chain length for a chain of certificate authorities.
    pub chain_length: u8,
    /// The password required in order to download the admin certificate over the web
    pub admin_access_password: String,
    /// The certificate type for the admin cert
    pub admin_cert: CertificateType,
    /// Is a signature required for ocsp requests?
    pub ocsp_signature: bool,
    /// The externally accessible https port, if accessible by https
    pub https_port: Option<u16>,
    /// The externally accessible http port, if accessible by http
    pub http_port: Option<u16>,
    /// The proxy configuration for this authority, must be blank or end with a /
    pub proxy: Option<String>,
    /// The pki name for the authority, used when operating a pki, must be blank or end with a /
    pub pki_name: Option<String>,
    /// The desired minimum debug level
    pub debug_level: Option<service::LogLevel>,
    /// Is tpm2 hardware required to setup the pki?
    #[cfg(feature = "tpm2")]
    pub tpm2_required: bool,
    /// The security module configuration
    security_config: Option<SecurityModuleConfiguration>,
}

impl CaConfiguration {
    /// Get the pki name for the configuration
    pub fn get_pki_name(&self) -> &str {
        if let Some(p) = &self.pki_name {
            p
        } else {
            ""
        }
    }

    /// Destroy the backend storage
    pub async fn destroy_backend(&self) {
        match &self.path {
            CaCertificateStorageBuilder::Nowhere => {}
            #[cfg(feature = "sqlite")]
            CaCertificateStorageBuilder::Sqlite(p) => {
                for p in get_sqlite_paths(p) {
                    let _e = std::fs::remove_file(p);
                }
            }
            #[cfg(feature = "mysql")]
            CaCertificateStorageBuilder::Mysql(_) => {
                // There is no file to remove, so the tables the authority owns are dropped.
                match self.path.build().await {
                    Ok(storage) => {
                        if let Err(_e) = storage.drop_tables().await {
                            service::log::error!("Failed to drop the tables of the mysql backend");
                        }
                    }
                    Err(_e) => {
                        service::log::error!("Unable to reach the mysql backend to destroy it")
                    }
                }
            }
        }
    }
}

/// The items used to configure a certificate authority
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub struct CaConfigurationAnswers {
    /// The signing method for the certificate authority
    pub sign_method: CertificateSigningMethod,
    /// Where to store the certificate authority
    pub path: CaCertificateStorageBuilderAnswers,
    /// Does this authority have a superior authority?
    pub inferior_to: Option<String>,
    /// The subject alternate names for the certificate authority.
    pub san: Vec<String>,
    /// The common name of the certificate authority
    pub common_name: String,
    /// The number of days the certificate authority should be good for.
    pub days: u32,
    /// The maximum chain length for a chain of certificate authorities.
    pub chain_length: u8,
    /// The password required in order to download the admin certificate over the web
    pub admin_access_password: userprompt::Password2,
    /// The certificate type for the admin cert
    pub admin_cert: CertificateTypeAnswers,
    /// Is a signature required for ocsp requests?
    pub ocsp_signature: bool,
    /// The externally accessible https port, if accessible by https
    pub https_port: Option<u16>,
    /// The externally accessible http port, if accessible by http
    pub http_port: Option<u16>,
    /// The proxy configuration for this authority
    pub proxy: Option<String>,
    /// The pki name for the authority, used when operating a pki
    pub pki_name: Option<String>,
    /// security module configuration
    pub security_module: SecurityModuleConfiguration,
}

impl Default for CaConfigurationAnswers {
    fn default() -> Self {
        Self::new()
    }
}

impl CaConfigurationAnswers {
    /// Get a local ca configuration
    pub fn get_local(&self) -> LocalCaConfigurationAnswers {
        LocalCaConfigurationAnswers {
            security_module: self.security_module.clone(),
            sign_method: self.sign_method,
            path: self.path.clone(),
            inferior_to: self.inferior_to.clone(),
            common_name: self.common_name.clone(),
            days: self.days,
            chain_length: self.chain_length,
            admin_access_password: self.admin_access_password.clone(),
            admin_cert: self.admin_cert.clone(),
            ocsp_signature: self.ocsp_signature,
        }
    }

    /// Get the pki name for the configuration
    pub fn get_pki_name(&self) -> &str {
        if let Some(p) = &self.pki_name {
            p
        } else {
            ""
        }
    }

    /// Construct a blank Self.
    pub fn new() -> Self {
        Self {
            sign_method: CertificateSigningMethod::Https(HttpsSigningMethod::RsaSha256),
            path: CaCertificateStorageBuilderAnswers::Nowhere,
            inferior_to: None,
            san: Vec::new(),
            common_name: "".to_string(),
            days: 1,
            chain_length: 0,
            admin_access_password: userprompt::Password2::new("".to_string()),
            admin_cert: Default::default(),
            ocsp_signature: false,
            http_port: None,
            https_port: None,
            proxy: None,
            pki_name: None,
            security_module: SecurityModuleConfiguration::default(),
        }
    }
}

/// The Authority Info Access for specifying certification validators.
pub struct PkixAuthorityInfoAccess {
    /// The der representation
    pub der: Vec<u8>,
}

impl PkixAuthorityInfoAccess {
    /// Create a new Self with the given list of urls, all assumed to be ocsp access urls.
    pub fn new(urls: Vec<String>) -> Self {
        let asn = yasna::construct_der(|w| {
            w.write_sequence_of(|w| {
                for url in urls {
                    w.next().write_sequence(|w| {
                        w.next().write_oid(&OID_OCSP.to_yasna());
                        let d = yasna::models::TaggedDerValue::from_tag_and_bytes(
                            yasna::Tag::context(6),
                            url.as_bytes().to_vec(),
                        );
                        w.next().write_tagged_der(&d);
                    });
                }
            });
        });
        Self { der: asn }
    }
}

/// Errors that can occur when attempting to load a certificate
#[derive(Clone, Debug)]
pub enum CertificateLoadingError {
    /// The certificate does not exist
    DoesNotExist(String),
    /// Cannot open the certificate
    CantOpen(String),
    /// Other io error
    OtherIo(String, String),
    /// The certificate loaded is invalid
    InvalidCert(String),
    /// There is no algorithm detected
    NoAlgorithm(String),
}

use egui_multiwin::egui;

/// The information needed to construct a CaCertificateStorage
#[derive(
    Clone,
    Debug,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
    strum::EnumIter,
)]
pub enum CaCertificateStorageBuilderAnswers {
    #[PromptComment = "Don't store certificates anywhere (only for testing)"]
    /// Certificates are stored nowhere
    Nowhere,
    #[cfg_attr(
        feature = "sqlite",
        PromptComment = "Store the certificates in a sqlite database on local storage"
    )]
    /// Ca uses a sqlite database on a filesystem
    #[cfg(feature = "sqlite")]
    Sqlite(userprompt::FileCreate),
    #[cfg_attr(
        feature = "mysql",
        PromptComment = "Store the certificates in a mysql database on a server"
    )]
    /// Ca uses a mysql database held on a server
    #[cfg(feature = "mysql")]
    Mysql(crate::main_config::DatabaseSettings),
}

impl CaCertificateStorageBuilderAnswers {
    /// The storage the construction wizard puts a new authority in.
    ///
    /// A database on local storage is preferred because it needs no server to talk to, so
    /// `database` is only used when no such backend is compiled in.
    pub fn from_wizard(path: std::path::PathBuf, database: Option<&DatabaseSettings>) -> Self {
        #[cfg(feature = "sqlite")]
        {
            let _ = database;
            Self::Sqlite(path.into())
        }
        #[cfg(all(not(feature = "sqlite"), feature = "mysql"))]
        {
            let _ = path;
            match database {
                Some(database) => Self::Mysql(database.clone()),
                None => Self::Nowhere,
            }
        }
        #[cfg(not(any(feature = "sqlite", feature = "mysql")))]
        {
            let _ = (path, database);
            Self::Nowhere
        }
    }
}

impl From<CaCertificateStorageBuilderAnswers> for CaCertificateStorageBuilder {
    fn from(value: CaCertificateStorageBuilderAnswers) -> Self {
        match value {
            CaCertificateStorageBuilderAnswers::Nowhere => CaCertificateStorageBuilder::Nowhere,
            #[cfg(feature = "sqlite")]
            CaCertificateStorageBuilderAnswers::Sqlite(p) => {
                CaCertificateStorageBuilder::Sqlite(p.to_path_buf())
            }
            #[cfg(feature = "mysql")]
            CaCertificateStorageBuilderAnswers::Mysql(d) => CaCertificateStorageBuilder::Mysql(d),
        }
    }
}

/// The information needed to construct a CaCertificateStorage
#[derive(
    Clone,
    Debug,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
    strum::EnumIter,
)]
pub enum CaCertificateStorageBuilder {
    #[PromptComment = "Don't store certificates anywhere (only for testing)"]
    /// Certificates are stored nowhere
    Nowhere,
    #[cfg_attr(
        feature = "sqlite",
        PromptComment = "Store the certificates in a sqlite database on local storage"
    )]
    /// Ca uses a sqlite database on a filesystem
    #[cfg(feature = "sqlite")]
    Sqlite(std::path::PathBuf),
    #[cfg_attr(
        feature = "mysql",
        PromptComment = "Store the certificates in a mysql database on a server"
    )]
    /// Ca uses a mysql database held on a server
    #[cfg(feature = "mysql")]
    Mysql(crate::main_config::DatabaseSettings),
}

impl CaCertificateStorageBuilder {
    /// The connection string used to reach a mysql server.
    ///
    /// Shared by everything that talks to the configured server so an authority stored in
    /// mysql and a web server using the same database agree on how to get there.
    #[cfg(feature = "mysql")]
    pub fn mysql_connection_string(settings: &DatabaseSettings) -> String {
        format!(
            "mysql://{}:{}@{}/{}",
            settings.username, settings.password, settings.url, settings.name,
        )
    }

    /// Remove relative paths, path might need to exist for this to succeed
    pub async fn remove_relative_paths(&mut self) -> Result<(), std::io::Error> {
        match self {
            Self::Nowhere => {}
            #[cfg(feature = "sqlite")]
            Self::Sqlite(p) => {
                if p.is_relative() {
                    use tokio::io::AsyncWriteExt;
                    let mut f = tokio::fs::File::create(&p).await?;
                    f.write_all(" ".as_bytes()).await?;
                    *p = p.canonicalize()?;
                }
            }
            // A server is not a path, so there is nothing to make absolute
            #[cfg(feature = "mysql")]
            Self::Mysql(_) => {}
        }
        Ok(())
    }

    /// Returns true if the item already exists.
    ///
    /// `None` means the answer could not be determined, which the caller has to treat as
    /// different from `Some(false)`: building an authority that is already there fails, and
    /// the cleanup done after that failure destroys the existing authority.
    pub async fn exists(&self) -> Option<bool> {
        match self {
            Self::Nowhere => Some(false),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(p) => Some(p.exists()),
            #[cfg(feature = "mysql")]
            Self::Mysql(settings) => Self::mysql_holds_authority(settings).await,
        }
    }

    /// Ask a mysql server whether an authority already occupies the configured database.
    ///
    /// A server holds an authority in tables rather than in a file that can be looked for,
    /// so the table every authority creates is asked for by name. A server that cannot be
    /// reached, or that will not answer the question, yields `None` rather than a guess.
    #[cfg(feature = "mysql")]
    async fn mysql_holds_authority(settings: &DatabaseSettings) -> Option<bool> {
        let url = Self::mysql_connection_string(settings);
        let options = mysql::Opts::from_url(url.as_str()).ok()?;
        let pool = mysql::Pool::new(options).ok()?;
        let storage = CaCertificateStorage::Mysql(pool);
        // `certs` is created by every authority no matter what it signs or where its admin
        // certificate is kept, so it identifies a database another authority already owns.
        let tables = storage
            .query_scalar::<i64>(
                "SELECT COUNT(*) FROM information_schema.tables \
                 WHERE table_schema = DATABASE() AND table_name = ?",
                &[DbValue::Text("certs".to_string())],
            )
            .await
            .ok()?;
        Some(tables > 0)
    }

    /// The gui friendly name for the type
    pub fn display(&self) -> &str {
        match self {
            Self::Nowhere => "Nowhere",
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_) => "Sqlite Database",
            #[cfg(feature = "mysql")]
            Self::Mysql(_) => "Mysql Database",
        }
    }

    /// Write a verified dump of the database this points at to `dest`.
    ///
    /// `rust-iot-destroy` calls this before it deletes anything, and treats a
    /// failure as a reason to stop; "verified" means the dump was read back, not
    /// merely attempted. A backend stored nowhere has nothing to dump and answers
    /// Ok trivially, writing no file.
    pub async fn dump_backup(&self, dest: &std::path::Path) -> Result<(), String> {
        match self {
            Self::Nowhere => Ok(()),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(path) => {
                let src = path.clone();
                let dest = dest.to_path_buf();
                tokio::task::spawn_blocking(move || {
                    // `VACUUM INTO` writes a consistent snapshot of the database
                    // to a new file, wal included, without needing the service to
                    // be stopped first.
                    let conn = async_sqlite::rusqlite::Connection::open(&src).map_err(|e| {
                        format!("the database {} could not be opened: {e}", src.display())
                    })?;
                    let dest_text = dest.display().to_string();
                    conn.execute_batch(&format!("VACUUM INTO '{}'", dest_text.replace('\'', "''")))
                        .map_err(|e| format!("the sqlite dump to {dest_text} failed: {e}"))?;
                    drop(conn);
                    // Open the snapshot back up and ask sqlite itself whether it
                    // is intact, rather than trusting that a file appeared.
                    let check = async_sqlite::rusqlite::Connection::open(&dest)
                        .and_then(|conn| {
                            conn.query_row("PRAGMA integrity_check", [], |row| {
                                row.get::<_, String>(0)
                            })
                        })
                        .map_err(|e| format!("the backup could not be checked: {e}"))?;
                    if check == "ok" {
                        Ok(())
                    } else {
                        Err(format!("the backup failed its integrity check: {check}"))
                    }
                })
                .await
                .map_err(|e| format!("the backup check did not finish: {e}"))?
            }
            #[cfg(feature = "mysql")]
            Self::Mysql(settings) => {
                let (host, port) = match settings.url.split_once(':') {
                    Some((host, port)) => (host, port),
                    None => (settings.url.as_str(), "3306"),
                };
                let file = std::fs::File::create(dest)
                    .map_err(|e| format!("the backup file could not be created: {e}"))?;
                // The password travels in the child's environment rather than its
                // command line, where every other account on the machine could
                // read it out of `ps` for the life of the dump.
                let status = tokio::process::Command::new("mysqldump")
                    .arg("--single-transaction")
                    .arg("--routines")
                    .arg("--triggers")
                    .arg("-h")
                    .arg(host)
                    .arg("-P")
                    .arg(port)
                    .arg("-u")
                    .arg(settings.username.as_str())
                    .arg(settings.name.as_str())
                    .env("MYSQL_PWD", settings.password.to_string())
                    .stdout(file)
                    .status()
                    .await
                    .map_err(|e| format!("failed to run mysqldump: {e}"))?;
                if !status.success() {
                    return Err(format!("mysqldump exited with {status}"));
                }
                let size = std::fs::metadata(dest)
                    .map_err(|e| format!("the dump could not be measured: {e}"))?
                    .len();
                if size == 0 {
                    return Err("mysqldump produced an empty file".to_string());
                }
                Ok(())
            }
        }
    }
}

/// Contains the options for setting ownership in a generic way
pub struct OwnerOptions {
    #[cfg(target_family = "unix")]
    /// The unix based user id
    uid: u32,
    #[cfg(target_family = "windows")]
    raw_sid: Vec<winapi::shared::minwindef::BYTE>,
    #[cfg(target_family = "windows")]
    tpo: crate::utility::TokenPrivilegesEnabled,
}

impl OwnerOptions {
    /// Construct a new Self
    #[cfg(target_family = "unix")]
    pub fn new(uid: u32) -> Self {
        Self { uid }
    }

    #[cfg(target_family = "windows")]
    pub fn new(username: &str) -> Self {
        service::log::debug!("Trying to lookup {}", username);
        let sid = windows_acl::helper::name_to_sid(username, None).unwrap(); //TODO remove this unwrap
        service::log::debug!("Lookup returned {:02X?}", sid);

        let luid = crate::utility::Luid::new(None, "SeRestorePrivilege").unwrap(); //TODO remove this unwrap
        let tp = crate::utility::TokenPrivileges::enable(luid);

        let token = crate::utility::Token::new_thread(winapi::um::winnt::TOKEN_ADJUST_PRIVILEGES);
        let token = if let Ok(t) = token {
            t
        } else {
            crate::utility::Token::new_process(winapi::um::winnt::TOKEN_ADJUST_PRIVILEGES).unwrap()
            //TODO remove this unwrap
        };
        service::log::debug!("Token is obtained");
        let tpo = crate::utility::TokenPrivilegesEnabled::new(token, tp).unwrap(); //TODO remove this unwrap
        service::log::debug!("token privileges obtained");

        Self { raw_sid: sid, tpo }
    }

    /// Set the owner of a single file
    #[cfg(target_family = "unix")]
    pub fn set_owner(&self, p: &PathBuf, permissions: u32) -> Result<(), std::io::Error> {
        if p.exists() {
            service::log::info!("Setting ownership of {}", p.display());
            std::os::unix::fs::chown(p, Some(self.uid), None)?;
            let mut perms = std::fs::metadata(p)?.permissions();
            std::os::unix::fs::PermissionsExt::set_mode(&mut perms, permissions);
            std::fs::set_permissions(p, perms)?;
            Ok(())
        } else {
            Err(std::io::Error::from(std::io::ErrorKind::NotFound))
        }
    }

    #[cfg(target_family = "windows")]
    fn get_utf16(value: &str) -> Vec<u16> {
        use std::os::windows::ffi::OsStrExt;
        std::ffi::OsStr::new(value)
            .encode_wide()
            .chain(std::iter::once(0))
            .collect()
    }

    #[cfg(target_family = "windows")]
    pub fn set_owner(&self, p: &PathBuf, permissions: u32) -> Result<(), std::io::Error> {
        service::log::debug!("Set owner of {}", p.display());
        let (ox, ow, or) = (
            ((permissions & 1) != 0),
            ((permissions & 2) != 0),
            ((permissions & 4) != 0),
        );
        let (gx, gw, gr) = (
            ((permissions & 0x8) != 0),
            ((permissions & 0x10) != 0),
            ((permissions & 0x20) != 0),
        );
        let (ux, uw, ur) = (
            ((permissions & 0x40) != 0),
            ((permissions & 0x80) != 0),
            ((permissions & 0x100) != 0),
        );

        let mut sid = self.raw_sid.clone();
        let owner = sid.as_mut_ptr() as winapi::um::winnt::PSID;

        let asdf = unsafe {
            winapi::um::aclapi::SetNamedSecurityInfoW(
                Self::get_utf16(p.as_os_str().to_str().unwrap()).as_mut_ptr(),
                winapi::um::accctrl::SE_FILE_OBJECT,
                winapi::um::winnt::OWNER_SECURITY_INFORMATION,
                owner,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        service::log::debug!("Set named security info returned {}", asdf);

        let mut perms = std::fs::metadata(p).unwrap().permissions(); //TODO remove the unwrap here?
        service::log::debug!("Read only {}", !uw);
        perms.set_readonly(!uw);
        std::fs::set_permissions(p, perms).unwrap(); //TODO remove this unwrap
        Ok(())
    }
}

/// Errors that can occur building a certificate storage
#[derive(Debug)]
pub enum StorageBuilderError {
    /// Unable to create the storage
    FailedToCreateStorage,
    /// Unable to initialize the storage
    FailedToInitStorage,
    /// The storage already exists
    AlreadyExists,
    /// Whether the storage already exists could not be determined.
    ///
    /// Building is refused rather than attempted, because building over storage that is
    /// already there fails, and cleaning up after that failure removes what was there.
    UnableToVerifyStorage,
}

impl CaCertificateStorageBuilder {
    /// Build the CaCertificateStorage from self
    /// # Arguments
    pub async fn build(&self) -> Result<CaCertificateStorage, StorageBuilderError> {
        let r = match self {
            CaCertificateStorageBuilder::Nowhere => Ok(CaCertificateStorage::Nowhere),
            #[cfg(feature = "sqlite")]
            CaCertificateStorageBuilder::Sqlite(p) => {
                service::log::info!("Building sqlite with {}", p.display());
                let mut count = 0;
                let mut pool;
                loop {
                    let p: &std::path::PathBuf = p;
                    let mode = async_sqlite::JournalMode::Wal;
                    service::log::info!("Attempting to create poolbuilder for sqlite");
                    pool = async_sqlite::PoolBuilder::new()
                        .path(p)
                        .journal_mode(mode)
                        .open()
                        .await;
                    if pool.is_err() {
                        count += 1;
                        service::log::info!(
                            "FAILED {} Attempting to create poolbuilder for sqlite",
                            count
                        );
                        if count > 10 {
                            return Err(StorageBuilderError::FailedToCreateStorage);
                        }
                    } else {
                        break;
                    }
                }
                Ok(CaCertificateStorage::Sqlite(
                    pool.map_err(|_| StorageBuilderError::FailedToCreateStorage)?,
                ))
            }
            #[cfg(feature = "mysql")]
            CaCertificateStorageBuilder::Mysql(settings) => {
                service::log::info!("Building mysql with {}", settings.url);
                let url = Self::mysql_connection_string(settings);
                let opts = mysql::Opts::from_url(url.as_str())
                    .map_err(|_| StorageBuilderError::FailedToCreateStorage)?;
                let pool = mysql::Pool::new(opts)
                    .map_err(|_| StorageBuilderError::FailedToCreateStorage)?;
                // Building the pool does not connect, and a server that is still starting up
                // is as unusable here as a sqlite file that cannot be opened, so it is
                // retried the same way.
                let mut count = 0;
                loop {
                    match pool.get_conn() {
                        Ok(_) => break,
                        Err(e) => {
                            service::log::info!("FAILED {count} connecting to mysql: {e}");
                            count += 1;
                            if count > 10 {
                                return Err(StorageBuilderError::FailedToCreateStorage);
                            }
                            tokio::time::sleep(std::time::Duration::from_millis(100)).await;
                        }
                    }
                }
                Ok(CaCertificateStorage::Mysql(pool))
            }
        };
        service::log::debug!("Done building storage");
        r
    }
}

/// Specifies how to access ca certificates on a ca
#[derive(Clone)]
pub enum CaCertificateStorage {
    /// The certificates are stored nowhere. Used for testing.
    Nowhere,
    /// The ca is held in a sqlite database
    #[cfg(feature = "sqlite")]
    Sqlite(async_sqlite::Pool),
    /// The ca is held in a mysql database on a server
    #[cfg(feature = "mysql")]
    Mysql(mysql::Pool),
}

impl std::fmt::Debug for CaCertificateStorage {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Nowhere => write!(f, "Nowhere"),
            #[cfg(feature = "sqlite")]
            Self::Sqlite(_arg0) => write!(f, "Sqlite"),
            #[cfg(feature = "mysql")]
            Self::Mysql(_arg0) => write!(f, "Mysql"),
        }
    }
}

/// The subject of the client certificate presented for this request.
///
/// Used as the actor field of an audit record; authorization has already happened against
/// the whole certificate, so any presented certificate identifies the caller well enough to
/// record.
///
/// This sits beside [`Ca::audit_record`] rather than in the request handlers because the file
/// behind `crate::ca` is not the same in every binary: the tool binaries point it at this
/// file with `#[path]`, while the server reaches it through the `pub use ca_common::*` in
/// `ca/mod.rs`. Anything an applet needs in order to record who acted has to live here, or
/// it silently disappears from half of the build.
pub(crate) fn caller_identity(s: &crate::utility::WebPageContext) -> String {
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

/// Errors while talking to the storage backend
#[derive(Debug)]
pub enum DbError {
    /// The statement could not be run or the results could not be read
    Failed,
}

impl std::fmt::Display for DbError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            DbError::Failed => write!(f, "the statement failed or the value was unreadable"),
        }
    }
}

impl std::error::Error for DbError {}

/// Lets code that still runs statements against the sqlite pool use `?` on values read
/// from a normalized row
#[cfg(feature = "sqlite")]
impl From<DbError> for async_sqlite::rusqlite::Error {
    fn from(value: DbError) -> Self {
        async_sqlite::rusqlite::Error::FromSqlConversionFailure(
            0,
            async_sqlite::rusqlite::types::Type::Text,
            Box::new(value),
        )
    }
}

/// A value handed to the storage backend as a statement parameter.
///
/// The sql text is written once with plain `?` placeholders and the values are passed in
/// placeholder order, so the same statement works on every backend.
#[derive(Clone, Debug, PartialEq)]
pub enum DbValue {
    /// A sql null
    Null,
    /// A 64 bit integer
    Int(i64),
    /// A string
    Text(String),
    /// Raw bytes
    Blob(Vec<u8>),
}

impl DbValue {
    /// An integer parameter
    pub fn int<T: Into<i64>>(value: T) -> Self {
        Self::Int(value.into())
    }

    /// A string parameter that may be absent
    pub fn opt_text(value: Option<String>) -> Self {
        match value {
            Some(value) => Self::Text(value),
            None => Self::Null,
        }
    }
}

/// A value as it came back out of the storage backend.
///
/// Backends disagree about which of `Text` and `Blob` a column comes back as, so reading
/// one as the other is allowed.
#[derive(Clone, Debug, PartialEq)]
pub enum DbCell {
    /// A sql null
    Null,
    /// A 64 bit integer
    Int(i64),
    /// A floating point number
    Real(f64),
    /// A string
    Text(String),
    /// Raw bytes
    Blob(Vec<u8>),
}

/// Read a value out of a [`DbCell`]
pub trait FromDbCell: Sized {
    /// Convert a single cell into Self
    fn from_cell(cell: &DbCell) -> Result<Self, DbError>;
}

impl FromDbCell for i64 {
    fn from_cell(cell: &DbCell) -> Result<Self, DbError> {
        match cell {
            DbCell::Int(v) => Ok(*v),
            _ => Err(DbError::Failed),
        }
    }
}

macro_rules! from_db_cell_int {
    ($($ty:ty),*) => {
        $(
            impl FromDbCell for $ty {
                fn from_cell(cell: &DbCell) -> Result<Self, DbError> {
                    match cell {
                        DbCell::Int(v) => <$ty>::try_from(*v).map_err(|_| DbError::Failed),
                        _ => Err(DbError::Failed),
                    }
                }
            }
        )*
    };
}

from_db_cell_int!(i32, u32, u16, i16, u8);

impl FromDbCell for String {
    fn from_cell(cell: &DbCell) -> Result<Self, DbError> {
        match cell {
            DbCell::Text(v) => Ok(v.clone()),
            DbCell::Blob(v) => String::from_utf8(v.clone()).map_err(|_| DbError::Failed),
            DbCell::Int(v) => Ok(v.to_string()),
            _ => Err(DbError::Failed),
        }
    }
}

impl FromDbCell for Vec<u8> {
    fn from_cell(cell: &DbCell) -> Result<Self, DbError> {
        match cell {
            DbCell::Blob(v) => Ok(v.clone()),
            DbCell::Text(v) => Ok(v.as_bytes().to_vec()),
            _ => Err(DbError::Failed),
        }
    }
}

impl<T: FromDbCell> FromDbCell for Option<T> {
    fn from_cell(cell: &DbCell) -> Result<Self, DbError> {
        match cell {
            DbCell::Null => Ok(None),
            other => T::from_cell(other).map(Some),
        }
    }
}

/// One row of results with the columns in the order they were selected
#[derive(Clone, Debug)]
pub struct DbRow {
    cells: Vec<DbCell>,
}

impl DbRow {
    /// Build a row from its cells
    pub fn new(cells: Vec<DbCell>) -> Self {
        Self { cells }
    }

    /// Normalize a row handed back by sqlite.
    ///
    /// Used by code that still runs its statement directly against the sqlite pool, so a
    /// row can be read the same way as one coming from any other backend.
    #[cfg(feature = "sqlite")]
    pub fn from_rusqlite(
        row: &async_sqlite::rusqlite::Row,
    ) -> Result<Self, async_sqlite::rusqlite::Error> {
        // The count lives on the statement, which is what the row borrows from
        let columns = row.as_ref().column_count();
        let mut cells = Vec::with_capacity(columns);
        for index in 0..columns {
            cells.push(sqlite_cell(row, index)?);
        }
        Ok(Self { cells })
    }

    /// Read the column at `index`
    pub fn get<T: FromDbCell>(&self, index: usize) -> Result<T, DbError> {
        let cell = self.cells.get(index).ok_or(DbError::Failed)?;
        T::from_cell(cell)
    }
}

/// Statements that have no meaning without a backend
const NOWHERE_ROWS: &str = "No storage backend, nothing to query";

impl CaCertificateStorage {
    /// Run a statement that returns nothing.
    ///
    /// A ca stored nowhere accepts every statement and does nothing, which is what the
    /// callers that only use this for testing expect.
    pub async fn execute(&self, sql: &str, params: &[DbValue]) -> Result<(), DbError> {
        match self {
            CaCertificateStorage::Nowhere => Ok(()),
            #[cfg(feature = "sqlite")]
            CaCertificateStorage::Sqlite(pool) => sqlite_execute(pool, sql, params).await,
            #[cfg(feature = "mysql")]
            CaCertificateStorage::Mysql(pool) => mysql_execute(pool, sql, params).await,
        }
    }

    /// Run a statement and return every row it produced.
    ///
    /// A ca stored nowhere has no rows at all.
    pub async fn query(&self, sql: &str, params: &[DbValue]) -> Result<Vec<DbRow>, DbError> {
        match self {
            CaCertificateStorage::Nowhere => {
                service::log::debug!("{}", NOWHERE_ROWS);
                Ok(Vec::new())
            }
            #[cfg(feature = "sqlite")]
            CaCertificateStorage::Sqlite(pool) => sqlite_query(pool, sql, params).await,
            #[cfg(feature = "mysql")]
            CaCertificateStorage::Mysql(pool) => mysql_query(pool, sql, params).await,
        }
    }

    /// Run a statement and return the first row, if there is one
    pub async fn query_one(&self, sql: &str, params: &[DbValue]) -> Result<DbRow, DbError> {
        self.query(sql, params)
            .await?
            .into_iter()
            .next()
            .ok_or(DbError::Failed)
    }

    /// Run a statement that must produce exactly one column of one row
    pub async fn query_scalar<T: FromDbCell>(
        &self,
        sql: &str,
        params: &[DbValue],
    ) -> Result<T, DbError> {
        let row = self.query_one(sql, params).await?;
        row.get(0)
    }

    /// Insert a row and return the id the backend generated for it
    pub async fn insert_returning_id(&self, sql: &str, params: &[DbValue]) -> Result<i64, DbError> {
        match self {
            CaCertificateStorage::Nowhere => Err(DbError::Failed),
            #[cfg(feature = "sqlite")]
            CaCertificateStorage::Sqlite(pool) => sqlite_insert(pool, sql, params).await,
            #[cfg(feature = "mysql")]
            CaCertificateStorage::Mysql(pool) => mysql_insert(pool, sql, params).await,
        }
    }

    /// Allocate a new request id from the backend
    pub async fn next_id(&self) -> Option<i64> {
        match self {
            // There is no place to remember an id
            CaCertificateStorage::Nowhere => None,
            other => other
                .insert_returning_id("INSERT INTO id VALUES (NULL)", &[])
                .await
                .ok(),
        }
    }

    /// Run several statements as a single transaction.
    ///
    /// Some operations have to write more than one row for one logical change, and
    /// [`Self::execute`] commits each statement the moment it runs (the connection
    /// itself may not even be the same one between calls). A failure partway
    /// through such a sequence then leaves rows pointing at rows that were never
    /// written. A ca stored nowhere has no transaction to open, and accepts the
    /// statements the way it accepts everything else.
    pub async fn transact(&self, statements: &[(&str, &[DbValue])]) -> Result<(), DbError> {
        match self {
            CaCertificateStorage::Nowhere => Ok(()),
            #[cfg(feature = "sqlite")]
            CaCertificateStorage::Sqlite(pool) => sqlite_transact(pool, statements).await,
            #[cfg(feature = "mysql")]
            CaCertificateStorage::Mysql(pool) => mysql_transact(pool, statements).await,
        }
    }

    /// Retrieve the record of the certificate with this serial being revoked.
    ///
    /// A certificate that is not revoked has no row to read, so it is reported with the same
    /// error as a storage failure. The caller has already looked the certificate up by
    /// serial, so this answers only the question of whether it was withdrawn.
    pub async fn revoked_by_serial(&self, serial: &[u8]) -> Result<RevokeData, DbError> {
        let row = self
            .query_one(
                "SELECT revoked.date, revoked.reason FROM revoked \
                 INNER JOIN serials ON revoked.id = serials.id \
                 WHERE serials.serial=?",
                &[DbValue::Blob(serial.to_vec())],
            )
            .await?;
        RevokeData::try_from(DbEntry::new(&row))
    }

    /// Look up the revocation record for a serial, telling "there is none" apart from "the
    /// query did not run".
    ///
    /// [`Self::revoked_by_serial`] folds both of those into [`DbError::Failed`], which is
    /// fine when the caller only wants the record. A responder answering for a certificate
    /// may not treat a database failure as "not revoked", because that reports a revoked
    /// certificate as good.
    pub async fn revocation_for_serial(
        &self,
        serial: &[u8],
    ) -> Result<Option<RevokeData>, DbError> {
        let rows = self
            .query(
                "SELECT revoked.date, revoked.reason FROM revoked \
                 INNER JOIN serials ON revoked.id = serials.id \
                 WHERE serials.serial=?",
                &[DbValue::Blob(serial.to_vec())],
            )
            .await?;
        match rows.first() {
            None => Ok(None),
            Some(row) => RevokeData::try_from(DbEntry::new(row)).map(Some),
        }
    }
}

/// The dialect specific text of a statement
#[derive(Clone, Copy, Debug, PartialEq)]
pub enum Dialect {
    /// A mysql server
    #[cfg(feature = "mysql")]
    Mysql,
    /// A sqlite database
    Sqlite,
}

impl CaCertificateStorage {
    /// The sql dialect this backend speaks
    pub fn dialect(&self) -> Dialect {
        match self {
            // Nothing is ever run against a ca stored nowhere, so the dialect only matters
            // for the sql text built for it, which is the plain form every backend accepts.
            CaCertificateStorage::Nowhere => Dialect::Sqlite,
            #[cfg(feature = "sqlite")]
            CaCertificateStorage::Sqlite(_) => Dialect::Sqlite,
            #[cfg(feature = "mysql")]
            CaCertificateStorage::Mysql(_) => Dialect::Mysql,
        }
    }

    /// The statement that stores a row, replacing any row already stored under the same key.
    ///
    /// See [`upsert_sql`].
    pub fn upsert_statement(&self, table: &str, columns: &[&str]) -> String {
        upsert_sql(self.dialect(), table, columns)
    }
}

/// The statement that stores a row, replacing any row already stored under the same key.
///
/// sqlite has `REPLACE INTO` for this. Mysql has no such statement, so the same result is
/// written as an insert that overwrites the non key columns when the key already exists.
/// `columns` must hold the key column first, then the columns it replaces.
fn upsert_sql(dialect: Dialect, table: &str, columns: &[&str]) -> String {
    let names = columns.join(", ");
    let placeholders = vec!["?"; columns.len()].join(", ");
    match dialect {
        Dialect::Sqlite => format!("REPLACE INTO {table} ({names}) VALUES ({placeholders})"),
        #[cfg(feature = "mysql")]
        Dialect::Mysql => {
            // Only the columns after the key can be overwritten, replacing the key with
            // itself would do nothing.
            let updates: Vec<String> = columns
                .iter()
                .skip(1)
                .map(|column| format!("{column}=VALUES({column})"))
                .collect();
            format!(
                "INSERT INTO {table} ({names}) VALUES ({placeholders}) ON DUPLICATE KEY UPDATE {}",
                updates.join(", ")
            )
        }
    }
}

/// Build the statement that creates one of the tables every ca needs.
///
/// sqlite types an auto assigned integer column as `INTEGER PRIMARY KEY`, mysql needs
/// `AUTO_INCREMENT`, and a mysql `BLOB` only holds 64k so certificates use `LONGBLOB`.
/// Every column name is quoted because a couple of them (`usage`, `key`) are words mysql
/// reserves, and both backends accept a backquoted name.
/// `if_not_exists` is used when validating an existing database, the plain form is used
/// when a new ca is built.
fn create_table(table: &str, dialect: Dialect, if_not_exists: bool) -> Option<String> {
    let sqlite = match table {
        "id" => Some("id ( `id` INTEGER PRIMARY KEY )"),
        "serials" => Some("serials ( `id` INTEGER PRIMARY KEY, `serial` BLOB)"),
        "hsm_labels" => Some("hsm_labels ( `id` INTEGER PRIMARY KEY, `label` TEXT)"),
        "p12" => Some("p12 ( `id` INTEGER PRIMARY KEY, `der` BLOB)"),
        "csr" => Some(
            "csr ( `id` INTEGER PRIMARY KEY, `requestor` TEXT, `email` TEXT, `phone` TEXT, \
             `pem` TEXT, `rejection` TEXT, `done` INTEGER DEFAULT 0 )",
        ),
        "sshr" => Some(
            "sshr ( `id` INTEGER PRIMARY KEY, `requestor` TEXT, `email` TEXT, `phone` TEXT, \
             `pubkey` TEXT, `principals` TEXT, `comment` TEXT, `usage` INTEGER, `rejection` \
             TEXT, `done` INTEGER DEFAULT 0 )",
        ),
        "certs" => Some("certs ( `id` INTEGER PRIMARY KEY, `der` BLOB )"),
        "revoked" => Some("revoked ( `id` INTEGER PRIMARY KEY, `date` TEXT, `reason` INTEGER)"),
        "searchable" => Some(
            "searchable ( `id` INTEGER PRIMARY KEY, `cn` TEXT, `country` TEXT, `state` TEXT, \
             `locality` TEXT, `organization` TEXT, `ou` TEXT)",
        ),
        "applets" => Some("applets ( `id` INTEGER PRIMARY KEY, `definition` TEXT)"),
        "group_membership" => Some(
            "group_membership ( `id` INTEGER PRIMARY KEY, `userid` INTEGER, `appletid` INTEGER, \
             `groupname` TEXT)",
        ),
        "audit" => Some(
            "audit ( `id` INTEGER PRIMARY KEY, `date` TEXT, `actor` TEXT, `peer` TEXT, \
             `action` TEXT, `serial` TEXT, `result` TEXT )",
        ),
        "schema_version" => Some("schema_version ( `version` INTEGER PRIMARY KEY )"),
        _ => None,
    }?;

    // The columns that get their id assigned by the backend rather than by the ca
    let generated = ["id", "applets", "group_membership"].contains(&table);
    let mysql = if generated {
        sqlite.replace("INTEGER PRIMARY KEY", "BIGINT AUTO_INCREMENT PRIMARY KEY")
    } else {
        sqlite.replace("INTEGER PRIMARY KEY", "BIGINT PRIMARY KEY")
    };
    // Certificates and keys are larger than the 64k a mysql BLOB holds
    let mysql = mysql.replace(" BLOB", " LONGBLOB");

    let body = match dialect {
        Dialect::Sqlite => sqlite,
        #[cfg(feature = "mysql")]
        Dialect::Mysql => mysql.as_str(),
    };
    let prefix = if if_not_exists {
        "CREATE TABLE IF NOT EXISTS "
    } else {
        "CREATE TABLE "
    };
    Some(format!("{prefix}{body}"))
}

/// Build the definition of one column of a table an applet owns.
///
/// The type names the two backends use for the same data differ, and a mysql `BLOB` cannot
/// be a key at all unless a key length is given, so a key that holds binary data becomes a
/// fixed length binary column there. An integer key is assigned by the backend, which sqlite
/// does for any `INTEGER PRIMARY KEY` but mysql has to be told to do.
fn field_descriptor(
    name: &str,
    field: &crate::applets::AppletTableField,
    dialect: Dialect,
) -> String {
    use crate::applets::FieldType;
    let mut s = format!("`{name}` ");
    match field.ty {
        FieldType::Integer => s.push_str(match dialect {
            Dialect::Sqlite => "INTEGER ",
            #[cfg(feature = "mysql")]
            Dialect::Mysql => "BIGINT ",
        }),
        FieldType::Text => s.push_str("TEXT "),
        FieldType::Blob => s.push_str(if field.primary_key {
            match dialect {
                Dialect::Sqlite => "BLOB ",
                #[cfg(feature = "mysql")]
                Dialect::Mysql => "VARBINARY(255) ",
            }
        } else {
            match dialect {
                Dialect::Sqlite => "BLOB ",
                #[cfg(feature = "mysql")]
                Dialect::Mysql => "LONGBLOB ",
            }
        }),
    }
    if field.primary_key {
        if matches!(field.ty, FieldType::Integer) {
            s.push_str(match dialect {
                Dialect::Sqlite => "",
                #[cfg(feature = "mysql")]
                Dialect::Mysql => "AUTO_INCREMENT ",
            });
        }
        s.push_str("PRIMARY KEY ");
    }
    if let Some(default) = &field.default {
        s.push_str(&format!("DEFAULT {default} "));
    }
    s
}

/// Run a statement against a sqlite pool
#[cfg(feature = "sqlite")]
async fn sqlite_execute(
    pool: &async_sqlite::Pool,
    sql: &str,
    params: &[DbValue],
) -> Result<(), DbError> {
    let sql = sql.to_string();
    let params = params.to_vec();
    pool.conn(move |conn| {
        conn.execute(
            sql.as_str(),
            async_sqlite::rusqlite::params_from_iter(params.iter()),
        )
    })
    .await
    .map_err(|_| DbError::Failed)?;
    Ok(())
}

/// Query a sqlite pool, normalizing each row
#[cfg(feature = "sqlite")]
async fn sqlite_query(
    pool: &async_sqlite::Pool,
    sql: &str,
    params: &[DbValue],
) -> Result<Vec<DbRow>, DbError> {
    let sql = sql.to_string();
    let params = params.to_vec();
    pool.conn(move |conn| {
        let mut stmt = conn.prepare(sql.as_str())?;
        let mut rows = stmt.query(async_sqlite::rusqlite::params_from_iter(params.iter()))?;
        let mut out: Vec<DbRow> = Vec::new();
        while let Some(row) = rows.next()? {
            out.push(DbRow::from_rusqlite(row)?);
        }
        Ok::<_, async_sqlite::rusqlite::Error>(out)
    })
    .await
    .map_err(|_| DbError::Failed)
}

/// Insert into a sqlite pool and return the generated row id
#[cfg(feature = "sqlite")]
async fn sqlite_insert(
    pool: &async_sqlite::Pool,
    sql: &str,
    params: &[DbValue],
) -> Result<i64, DbError> {
    let sql = sql.to_string();
    let params = params.to_vec();
    let id = pool
        .conn(move |conn| {
            conn.execute(
                sql.as_str(),
                async_sqlite::rusqlite::params_from_iter(params.iter()),
            )?;
            Ok::<_, async_sqlite::rusqlite::Error>(conn.last_insert_rowid())
        })
        .await
        .map_err(|_| DbError::Failed)?;
    Ok(id)
}

/// Run a set of statements against a sqlite pool inside one transaction.
#[cfg(feature = "sqlite")]
async fn sqlite_transact(
    pool: &async_sqlite::Pool,
    statements: &[(&str, &[DbValue])],
) -> Result<(), DbError> {
    let statements: Vec<(String, Vec<DbValue>)> = statements
        .iter()
        .map(|(sql, params)| (sql.to_string(), params.to_vec()))
        .collect();
    // The pool hands out connections round robin, so the begin and the commit have
    // to happen inside a single closure or they would run on different connections.
    pool.conn_mut(move |conn| {
        let tx = conn.transaction()?;
        for (sql, params) in &statements {
            tx.execute(
                sql.as_str(),
                async_sqlite::rusqlite::params_from_iter(params.iter()),
            )?;
        }
        tx.commit()
    })
    .await
    .map_err(|_| DbError::Failed)?;
    Ok(())
}

/// Run a set of statements against a mysql pool inside one transaction.
#[cfg(feature = "mysql")]
async fn mysql_transact(
    pool: &mysql::Pool,
    statements: &[(&str, &[DbValue])],
) -> Result<(), DbError> {
    let pool = pool.clone();
    let statements: Vec<(String, Vec<mysql::Value>)> = statements
        .iter()
        .map(|(sql, params)| (sql.to_string(), to_mysql_values(params)))
        .collect();
    tokio::task::spawn_blocking(move || -> Result<(), DbError> {
        use mysql::prelude::Queryable;
        let mut conn = pool.get_conn().map_err(|_| DbError::Failed)?;
        let mut tx = conn
            .start_transaction(mysql::TxOpts::default())
            .map_err(|e| report_failure("BEGIN", e))?;
        for (sql, params) in &statements {
            tx.exec_drop(sql.as_str(), params.clone())
                .map_err(|e| report_failure(sql.as_str(), e))?;
        }
        tx.commit().map_err(|e| report_failure("COMMIT", e))?;
        Ok(())
    })
    .await
    .map_err(|_| DbError::Failed)?
}

/// Read one sqlite column into a normalized cell
#[cfg(feature = "sqlite")]
fn sqlite_cell(
    row: &async_sqlite::rusqlite::Row,
    index: usize,
) -> Result<DbCell, async_sqlite::rusqlite::Error> {
    use async_sqlite::rusqlite::types::Type;
    let value = row.get_ref(index)?;
    let cell = match value.data_type() {
        Type::Null => DbCell::Null,
        Type::Integer => DbCell::Int(row.get::<usize, i64>(index)?),
        Type::Real => DbCell::Real(row.get::<usize, f64>(index)?),
        Type::Text => DbCell::Text(row.get::<usize, String>(index)?),
        Type::Blob => DbCell::Blob(row.get::<usize, Vec<u8>>(index)?),
    };
    Ok(cell)
}

/// The mysql crate is synchronous, so every statement runs on the blocking pool
#[cfg(feature = "mysql")]
async fn mysql_execute(pool: &mysql::Pool, sql: &str, params: &[DbValue]) -> Result<(), DbError> {
    let pool = pool.clone();
    let sql = sql.to_string();
    let params = to_mysql_values(params);
    tokio::task::spawn_blocking(move || -> Result<(), DbError> {
        use mysql::prelude::Queryable;
        let mut conn = pool.get_conn().map_err(|_| DbError::Failed)?;
        conn.exec_drop(sql.as_str(), params)
            .map_err(|e| report_failure(sql.as_str(), e))
    })
    .await
    .map_err(|_| DbError::Failed)?
}

/// Query a mysql pool, normalizing each row
#[cfg(feature = "mysql")]
async fn mysql_query(
    pool: &mysql::Pool,
    sql: &str,
    params: &[DbValue],
) -> Result<Vec<DbRow>, DbError> {
    let pool = pool.clone();
    let sql = sql.to_string();
    let params = to_mysql_values(params);
    let rows = tokio::task::spawn_blocking(move || -> Result<Vec<Vec<DbCell>>, DbError> {
        use mysql::prelude::Queryable;
        let mut conn = pool.get_conn().map_err(|_| DbError::Failed)?;
        let rows: Vec<mysql::Row> = conn
            .exec(sql.as_str(), params)
            .map_err(|e| report_failure(sql.as_str(), e))?;
        Ok(rows
            .into_iter()
            .map(|row| row.unwrap().into_iter().map(from_mysql_value).collect())
            .collect())
    })
    .await
    .map_err(|_| DbError::Failed)??;
    Ok(rows.into_iter().map(DbRow::new).collect())
}

/// Insert into a mysql pool and return the generated row id
#[cfg(feature = "mysql")]
async fn mysql_insert(pool: &mysql::Pool, sql: &str, params: &[DbValue]) -> Result<i64, DbError> {
    let pool = pool.clone();
    let sql = sql.to_string();
    let params = to_mysql_values(params);
    let id = tokio::task::spawn_blocking(move || -> Result<i64, DbError> {
        use mysql::prelude::Queryable;
        let mut conn = pool.get_conn().map_err(|_| DbError::Failed)?;
        conn.exec_drop(sql.as_str(), params)
            .map_err(|e| report_failure(sql.as_str(), e))?;
        Ok(conn.last_insert_id() as i64)
    })
    .await
    .map_err(|_| DbError::Failed)?;
    id
}

/// Every statement failure is reported with the statement that caused it.
///
/// The error type the rest of the code sees is deliberately vague, so without this the server
/// would refuse a statement and nothing would say which one or why.
#[cfg(feature = "mysql")]
fn report_failure(sql: &str, error: mysql::Error) -> DbError {
    service::log::error!("mysql rejected \"{sql}\": {error}");
    DbError::Failed
}

/// Turn normalized parameters into the form the mysql crate expects
#[cfg(feature = "mysql")]
fn to_mysql_values(params: &[DbValue]) -> Vec<mysql::Value> {
    params
        .iter()
        .map(|param| match param {
            DbValue::Null => mysql::Value::NULL,
            DbValue::Int(v) => mysql::Value::Int(*v),
            DbValue::Text(v) => mysql::Value::Bytes(v.as_bytes().to_vec()),
            DbValue::Blob(v) => mysql::Value::Bytes(v.clone()),
        })
        .collect()
}

/// Turn a mysql value into a normalized cell
#[cfg(feature = "mysql")]
fn from_mysql_value(value: mysql::Value) -> DbCell {
    match value {
        mysql::Value::NULL => DbCell::Null,
        mysql::Value::Int(v) => DbCell::Int(v),
        mysql::Value::UInt(v) => DbCell::Int(i64::try_from(v).unwrap_or(i64::MAX)),
        mysql::Value::Float(v) => DbCell::Real(v as f64),
        mysql::Value::Double(v) => DbCell::Real(v),
        // mysql hands back both text and binary columns as bytes
        mysql::Value::Bytes(v) => DbCell::Blob(v),
        _ => DbCell::Text(String::new()),
    }
}

#[cfg(feature = "sqlite")]
impl async_sqlite::rusqlite::ToSql for DbValue {
    fn to_sql(
        &self,
    ) -> Result<async_sqlite::rusqlite::types::ToSqlOutput<'_>, async_sqlite::rusqlite::Error> {
        use async_sqlite::rusqlite::types::{Null, ToSqlOutput};
        let out = match self {
            DbValue::Null => ToSqlOutput::from(Null),
            DbValue::Int(v) => ToSqlOutput::from(*v),
            DbValue::Text(v) => ToSqlOutput::from(v.as_str()),
            DbValue::Blob(v) => ToSqlOutput::from(v.as_slice()),
        };
        Ok(out)
    }
}

/// Represents a certificate that has not been signed yet.
pub struct CaCertificateToBeSigned {
    /// The algorithm used for the certificate
    pub algorithm: HttpsSigningMethod,
    /// Where the certificate is stored
    pub medium: CaCertificateStorage,
    /// The certificate signing request parameters
    pub csr: rcgen::CertificateSigningRequestParams,
    /// The optional key pair
    pub keypair: Option<Keypair>,
    /// The certificate name to use for storage
    pub name: String,
    /// The serial of the certificate to be signed
    pub serial: Vec<u8>,
}

impl CaCertificateToBeSigned {
    /// Generate a random serial number. 20 bytes should be enough to never have a collision.
    pub fn calc_sn() -> ([u8; 20], rcgen::SerialNumber) {
        let mut snb = [0; 20];
        snb = rand::random();
        let sn = rcgen::SerialNumber::from_slice(&snb);
        (snb, sn)
    }
}

/// The errors that can occur when importing a p12 (pkcs12) certificate.
#[derive(Debug)]
pub enum Pkcs12ImportError {
    /// The signing method is not supported
    InvalidSigningMethod,
    /// The certificate type is invalid or not supported
    InvalidCertificate,
    /// The keypair is invalid
    InvalidKeypair,
}

impl TryFrom<cert_common::pkcs12::Pkcs12> for CaCertificate {
    type Error = Pkcs12ImportError;
    fn try_from(value: cert_common::pkcs12::Pkcs12) -> Result<Self, Self::Error> {
        let cert_der = value.cert;
        let cert = {
            use der::Decode;
            x509_cert::Certificate::from_der(&cert_der)
        };
        let mut serial = None;
        if let Ok(x509_cert) = cert {
            let mut name = "whatever".to_string();
            for a in &value.attributes {
                if let BagAttribute::FriendlyName(n) = a {
                    n.clone_into(&mut name);
                    break;
                }
            }
            let algorithm = x509_cert.signature_algorithm;
            serial = Some(x509_cert.tbs_certificate.serial_number.as_bytes().to_vec());
            return Ok(Self {
                medium: CaCertificateStorage::Nowhere,
                data: CertificateData::Https(HttpsCertificate {
                    algorithm: algorithm.try_into().unwrap(),
                    cert: cert_der.to_owned(),
                    keypair: Some(Keypair::NotHsm(value.pkey)),
                    attributes: value.attributes.clone(),
                }),
                name,
                serial: x509_cert.tbs_certificate.serial_number.as_bytes().to_vec(),
            });
        }
        use ssh_encoding::Decode;
        let cert = ssh_key::Certificate::from_bytes(&cert_der);
        if let Ok(cert) = cert {
            let private = value.pkey;
            let mut pk = private.as_ref();
            let keypair = ssh_key::private::KeypairData::decode(&mut pk)
                .map_err(|_| Pkcs12ImportError::InvalidKeypair)?;
            let t = match &keypair {
                ssh_key::private::KeypairData::Ed25519(_) => SshSigningMethod::Ed25519,
                ssh_key::private::KeypairData::Rsa(_) => SshSigningMethod::Rsa,
                _ => return Err(Pkcs12ImportError::InvalidSigningMethod),
            };
            return Ok(Self {
                medium: CaCertificateStorage::Nowhere,
                data: CertificateData::Ssh(SshCertificate {
                    algorithm: t,
                    keypair: Some(keypair),
                    cert,
                }),
                name: "whatever".to_string(),
                serial: serial.unwrap(),
            });
        }
        Err(Pkcs12ImportError::InvalidCertificate)
    }
}

/// Errors that can occur when saving a certificate
#[derive(Debug)]
pub enum CertificateSaveError {
    /// Unable to save for some reason
    FailedToSave,
    /// The certificate being saved is invalid
    FailedToParseCertificate,
}

impl CaCertificateStorage {
    /// The schema version this build expects.
    ///
    /// Bump this together with a step in [`Self::migrate`] whenever a release
    /// changes what the tables have to look like.
    const SCHEMA_VERSION: i64 = 1;

    /// Perform any needed in place updates to the database
    /// This prevents the need to build a new ca for database additions.
    pub async fn validate(&mut self) -> Result<(), ()> {
        service::log::info!("Validating database tables");
        for table in [
            "revoked",
            "searchable",
            "applets",
            "group_membership",
            "audit",
            "schema_version",
        ] {
            if let Some(sql) = create_table(table, self.dialect(), true) {
                self.execute(&sql, &[]).await.map_err(|_| ())?;
            }
        }
        self.run_migrations().await?;
        use crate::applets::AppletTrait;
        if let Some(applets) = self.retrieve_all_applets().await {
            for (id, applet) in applets {
                for table in applet.table_setup() {
                    let full_table = format!("applet_{}_{}", id, table.name);
                    let fs: Vec<String> = table
                        .fields
                        .iter()
                        .map(|a| self.get_field_descriptor(&a.0, &a.1))
                        .collect();
                    let fields = fs.join(", ");
                    let query = format!("CREATE TABLE IF NOT EXISTS {full_table} ({fields})");
                    self.execute(&query, &[]).await.map_err(|_| ())?;
                }
            }
        }
        Ok(())
    }

    /// Stamp or advance the schema version of this database, refusing to open one
    /// written by a newer build.
    ///
    /// A database predating version stamping has no row to read; every table it
    /// holds is one `validate` has just created if it was missing, so it is stamped
    /// with the current version rather than migrated through steps that would only
    /// re-do what the tables already describe. A *newer* version than this build
    /// means somebody rolled the binary backwards, and writing into tables this
    /// build does not understand is how a downgrade corrupts an authority, so the
    /// load is refused instead.
    async fn run_migrations(&mut self) -> Result<(), ()> {
        let stored = self
            .query_scalar::<i64>("SELECT `version` FROM schema_version", &[])
            .await
            .ok();
        match stored {
            None => {
                self.execute(
                    "INSERT INTO schema_version (`version`) VALUES (?)",
                    &[DbValue::int(Self::SCHEMA_VERSION)],
                )
                .await
                .map_err(|_| ())?;
            }
            Some(v) if v > Self::SCHEMA_VERSION => {
                service::log::error!(
                    "The database is at schema version {v}, newer than this build understands \
                     ({}). Refusing to open it.",
                    Self::SCHEMA_VERSION
                );
                return Err(());
            }
            Some(v) => {
                for target in v + 1..=Self::SCHEMA_VERSION {
                    self.migrate(v, target).await?;
                    self.execute(
                        "UPDATE schema_version SET `version` = ?",
                        &[DbValue::int(target)],
                    )
                    .await
                    .map_err(|_| ())?;
                    service::log::info!("Database migrated to schema version {target}");
                }
            }
        }
        Ok(())
    }

    /// Apply the changes that take the database from one schema version to the next.
    async fn migrate(&mut self, from: i64, to: i64) -> Result<(), ()> {
        // Nothing shipped yet needs a data migration; version 1 is what the tables
        // already describe. Column additions and data moves for future versions
        // belong here, one step per version, each idempotent enough to survive a
        // crash between the change and the version update.
        service::log::info!("Migrating database from schema version {from} to {to}");
        Ok(())
    }

    /// Drop every table an authority owns.
    ///
    /// This is only meaningful for a backend that holds an authority inside a server, because
    /// a backend that holds it in a file is destroyed by removing the file.
    pub async fn drop_tables(&self) -> Result<(), DbError> {
        // The applet tables are named after the applets installed in the authority, so they
        // have to be listed before the table that names them is dropped.
        if let Some(applets) = self.retrieve_all_applets().await {
            for (id, applet) in applets {
                for table in applet.table_setup() {
                    let full_table = format!("applet_{}_{}", id, table.name);
                    self.execute(&format!("DROP TABLE IF EXISTS {full_table}"), &[])
                        .await?;
                }
            }
        }
        for table in [
            "revoked",
            "searchable",
            "certs",
            "serials",
            "hsm_labels",
            "p12",
            "csr",
            "sshr",
            "group_membership",
            "applets",
            "audit",
            "schema_version",
            "id",
        ] {
            self.execute(&format!("DROP TABLE IF EXISTS {table}"), &[])
                .await?;
        }
        Ok(())
    }

    /// Retrieve a descriptor for creating tables
    fn get_field_descriptor(&self, name: &str, field: &crate::applets::AppletTableField) -> String {
        field_descriptor(name, field, self.dialect())
    }

    /// Retrieve the specified applet
    pub async fn retrieve_applet(&self, id: i64) -> Option<crate::applets::AppletInstance> {
        if matches!(self, CaCertificateStorage::Nowhere) {
            return None;
        }
        let def = self
            .query_scalar::<String>(
                "SELECT definition FROM applets WHERE id=?",
                &[DbValue::int(id)],
            )
            .await
            .ok()?;
        let a: crate::applets::AppletInstance = toml::from_str(&def).ok()?;
        Some(a)
    }

    /// Retrieve all applets
    pub async fn retrieve_all_applets(
        &self,
    ) -> Option<HashMap<u32, crate::applets::AppletInstance>> {
        if matches!(self, CaCertificateStorage::Nowhere) {
            return None;
        }
        let rows = self
            .query("SELECT id, definition FROM applets", &[])
            .await
            .ok()?;
        let mut hm = HashMap::new();
        for row in rows {
            let id: u32 = row.get(0).ok()?;
            let definition: String = row.get(1).ok()?;
            if let Ok(a) = toml::from_str(&definition) {
                hm.insert(id, a);
            }
        }
        Some(hm)
    }

    /// Insert a new applet into the database
    pub async fn insert_new_applet(
        &mut self,
        applet: crate::applets::AppletInstance,
    ) -> Result<usize, ()> {
        let applet_def = toml::to_string(&applet).map_err(|_| ())?;
        self.insert_returning_id(
            "INSERT INTO applets (definition) VALUES (?)",
            &[DbValue::Text(applet_def)],
        )
        .await
        // The callers only check that the insert worked, but the count was always one row
        .map(|_| 1)
        .map_err(|_| ())
    }

    /// Initialize the storage medium
    pub async fn init(&mut self, settings: &crate::ca::CaConfiguration) -> Result<(), ()> {
        let sign_method = settings.sign_method;
        let admin_cert = settings.admin_cert.clone();
        let mut tables = vec!["id", "serials", "hsm_labels"];
        if let CertificateType::Soft(_) = admin_cert {
            tables.push("p12");
        }
        tables.push(match sign_method {
            CertificateSigningMethod::Https(_) => "csr",
            CertificateSigningMethod::Ssh(_) => "sshr",
        });
        tables.push("certs");
        for table in tables {
            let sql = create_table(table, self.dialect(), false)
                .ok_or(())
                .expect("the table is defined");
            self.execute(&sql, &[]).await.map_err(|_| ())?;
        }
        self.validate().await?;
        Ok(())
    }

    /// Save this certificate to the storage medium
    pub async fn save_to_medium(
        &self,
        ca: &mut Ca,
        cert: CaCertificate,
        password: &str,
    ) -> Result<(), CertificateSaveError> {
        let hsm_label = if let Some(a) = cert.data.hsm_label() {
            if a.is_empty() {
                Some(cert.name.clone())
            } else {
                Some(a)
            }
        } else {
            Some(cert.name.clone())
        };
        service::log::debug!(
            "Save {:02x?} {} to medium {:?}",
            cert.serial,
            cert.name,
            hsm_label
        );
        let id = ca
            .get_new_request_id()
            .await
            .ok_or(CertificateSaveError::FailedToSave)?;
        let cert_der = &cert
            .contents()
            .map_err(|_| CertificateSaveError::FailedToParseCertificate)?;
        ca.save_user_cert(
            id,
            cert_der,
            Some(
                &cert
                    .get_snb()
                    .map_err(|_| CertificateSaveError::FailedToParseCertificate)?,
            ),
        )
        .await;
        if let Some(label) = hsm_label {
            service::log::info!("Inserting hsm data for {}", id);
            self.execute(
                "INSERT INTO hsm_labels (id, label) VALUES (?, ?)",
                &[DbValue::int(id), DbValue::Text(label)],
            )
            .await
            .map_err(|_| CertificateSaveError::FailedToSave)?;
        }
        if let Some(p12) = cert.try_p12(password) {
            service::log::info!("Inserting p12 data {:02X?} for {}", p12, id);
            self.execute(
                "INSERT INTO p12 (id, der) VALUES (?, ?)",
                &[DbValue::int(id), DbValue::Blob(p12)],
            )
            .await
            .map_err(|_| CertificateSaveError::FailedToSave)?;
        }
        Ok(())
    }

    /// Load a certificate from the storage medium
    pub async fn load_hsm_from_medium(
        &self,
        hsm: Arc<crate::hsm2::SecurityModule>,
        name: &str,
    ) -> Result<CaCertificate, CertificateLoadingError> {
        {
            let name = name.to_owned();
            let serial: Vec<u8> = self
                .query_scalar(
                    "SELECT serial FROM hsm_labels LEFT JOIN serials ON hsm_labels.id=serials.id WHERE label=?",
                    &[DbValue::Text(name.clone())],
                )
                .await
                .map_err(|_| {
                    service::log::debug!("Cannot load cert {}", name);
                    CertificateLoadingError::DoesNotExist(name.to_string())
                })?;
            let serial2 = serial.clone();
            let cert: Vec<u8> = self
                .query_scalar(
                    "SELECT der FROM certs LEFT JOIN serials on certs.id=serials.id WHERE serials.serial=?",
                    &[DbValue::Blob(serial.clone())],
                )
                .await
                .map_err(|_| {
                    service::log::debug!("Cannot load cert {}", name);
                    CertificateLoadingError::DoesNotExist(name.to_string())
                })?;
            let (alg, kp) = {
                let hsm_cert = crate::hsm2::KeyPair::load_with_label(hsm, &name);
                let kp = hsm_cert
                    .as_ref()
                    .ok_or(CertificateLoadingError::NoAlgorithm(name.to_string()));
                if let Ok(kp) = kp {
                    let alg = kp
                        .https_algorithm()
                        .ok_or(CertificateLoadingError::NoAlgorithm(name.to_string()))?;
                    let hsm_cert = hsm_cert.map(Keypair::Hsm);
                    (alg, hsm_cert)
                } else {
                    use der::Decode;
                    let cert: Result<x509_cert::certificate::CertificateInner, der::Error> =
                        x509_cert::Certificate::from_der(&cert);
                    let cert = cert.unwrap();
                    let alg = cert.signature_algorithm;
                    let cid = const_oid::ObjectIdentifier::from_bytes(alg.oid.as_bytes())
                        .map_err(|e| CertificateLoadingError::NoAlgorithm(e.to_string()))?;
                    let alg_b = cert_common::oid::Oid::from_const(cid);
                    let alg = if alg_b == *cert_common::oid::OID_PKCS1_SHA256_RSA_ENCRYPTION {
                        HttpsSigningMethod::RsaSha256
                    } else if alg_b == *cert_common::oid::OID_ECDSA_P384_SHA384_SIGNING {
                        HttpsSigningMethod::EcdsaSha384
                    } else {
                        panic!("Unknown signing algorithm : {:?}", alg_b);
                    };
                    (alg, None)
                }
            };
            //TODO dynamically pick the correct certificate type here
            let hcert = HttpsCertificate {
                algorithm: alg,
                cert,
                keypair: kp,
                attributes: Vec::new(),
            };
            let cert = CaCertificate {
                medium: self.clone(),
                data: CertificateData::Https(hcert),
                name: name.to_owned(),
                serial: serial2,
            };
            Ok(cert)
        }
    }

    /// Load a certificate from the storage medium
    pub async fn load_p12_from_medium(
        &self,
        label: &str,
    ) -> Result<ProtectedPkcs12, CertificateLoadingError> {
        service::log::debug!("Attempting to load {} from storage p12", label);
        {
            let label = label.to_owned();
            let label2 = label.to_owned();
            let id: i64 = self
                .query_scalar(
                    "SELECT id FROM hsm_labels WHERE label=?",
                    &[DbValue::Text(label.clone())],
                )
                .await
                .map_err(|e| {
                    service::log::debug!("Cannot load cert {} - {:?}", label2, e);
                    CertificateLoadingError::DoesNotExist(label2.clone())
                })?;
            let cert: Result<Vec<u8>, DbError> = self
                .query_scalar("SELECT der FROM p12 WHERE id=?", &[DbValue::int(id)])
                .await;
            let p12 = cert_common::pkcs12::ProtectedPkcs12 {
                contents: cert.map_err(|_e| {
                    service::log::debug!("Failed to parse open pkcs12 of {}", label2);
                    CertificateLoadingError::DoesNotExist(label2)
                })?,
                id,
            };
            Ok(p12)
        }
    }
}

/// A keypair that can be in the hsm or not
#[derive(Clone, Debug)]
pub enum Keypair {
    /// A keypair contained in the hsm
    Hsm(crate::hsm2::KeyPair),
    /// A keypair not contained in the hsm
    NotHsm(Zeroizing<Vec<u8>>),
}

impl Keypair {
    /// Get the private key if possible
    pub fn private(&self) -> Option<&Zeroizing<Vec<u8>>> {
        if let Keypair::NotHsm(a) = self {
            Some(a)
        } else {
            None
        }
    }

    /// Erase the private key of the certificate
    pub fn erase_private(&mut self) {
        match self {
            Self::Hsm(_) => {}
            Self::NotHsm(k) => {
                *k = Zeroizing::new(Vec::new());
            }
        }
    }

    /// Get the hsm keypair, if possible
    pub fn hsm_keypair(&self) -> Option<&crate::hsm2::KeyPair> {
        match self {
            Keypair::Hsm(k) => Some(k),
            Keypair::NotHsm(_) => None,
        }
    }

    /// Sign a chunk of data
    pub fn sign(&self, data: &[u8]) -> Option<Vec<u8>> {
        match self {
            Keypair::Hsm(k) => k.sign(data).ok(),
            Keypair::NotHsm(_k) => {
                todo!();
            }
        }
    }
}

/// An https certificate
#[derive(Clone, Debug)]
pub struct HttpsCertificate {
    /// The algorithm used for the certificate
    pub algorithm: HttpsSigningMethod,
    /// The public certificate in der format
    pub cert: Vec<u8>,
    /// The keypair or a private key
    pub keypair: Option<Keypair>,
    /// The extra attributes for the certificate
    pub attributes: Vec<cert_common::pkcs12::BagAttribute>,
}

impl CertificateDataTrait for HttpsCertificate {
    fn hsm_label(&self) -> Option<String> {
        self.keypair.as_ref().and_then(|kp| {
            let keypair = kp.hsm_keypair();
            let label = keypair.map(|kp| {
                use crate::hsm2::KeyPairTrait;
                kp.label()
            });
            let kp2 = kp.private();
            let label3 = if kp2.is_some() {
                let mut r = None;
                for attr in &self.attributes {
                    match attr {
                        BagAttribute::FriendlyName(n) => r = Some(n.to_owned()),
                        _ => {}
                    }
                }
                r
            } else {
                None
            };
            label.or(label3)
        })
    }

    fn erase_private_key(&mut self) {
        if let Some(c) = self.keypair.as_mut() {
            c.erase_private();
        }
    }

    fn public_pem(&self) -> Option<String> {
        use der::Decode;
        let doc: der::Document = der::Document::from_der(&self.cert).ok()?;
        doc.to_pem("CERTIFICATE", pkcs8::LineEnding::CRLF).ok()
    }

    fn sign_csr(
        &self,
        csr: CaCertificateToBeSigned,
    ) -> Result<CaCertificate, CertificateSigningError> {
        let (ca_cert_der, issuer_key) = self
            .get_rcgen_cert_and_keypair()
            .ok_or(CertificateSigningError::UnableToSign)?;
        let issuer = rcgen::Issuer::from_ca_cert_der(&ca_cert_der, issuer_key)
            .map_err(|_| CertificateSigningError::UnableToSign)?;
        let rc_cert = csr
            .csr
            .signed_by(&issuer)
            .map_err(|_| CertificateSigningError::UnableToSign)?;
        let der = rc_cert.der().to_vec();
        use der::Decode;
        let x509 = x509_cert::Certificate::from_der(&der)
            .map_err(|_| CertificateSigningError::UndecipherableX509Generated)?;
        let local_key_id = x509.tbs_certificate.serial_number.as_bytes().to_vec();
        Ok(CaCertificate {
            medium: CaCertificateStorage::Nowhere,
            data: CertificateData::Https(HttpsCertificate {
                algorithm: csr.algorithm,
                cert: der,
                keypair: csr.keypair,
                attributes: vec![
                    BagAttribute::LocalKeyId(local_key_id.clone()),
                    BagAttribute::FriendlyName(csr.name.clone()),
                ],
            }),
            name: csr.name.clone(),
            serial: local_key_id,
        })
    }

    fn get_attributes(&self) -> Vec<cert_common::pkcs12::BagAttribute> {
        self.attributes.clone()
    }

    fn try_p12(&self, serial: Vec<u8>, password: &str) -> Option<Vec<u8>> {
        self.keypair.as_ref().and_then(|kp| {
            let keypair = kp.private();
            keypair.map(|kp| {
                let p12: cert_common::pkcs12::Pkcs12 = cert_common::pkcs12::Pkcs12 {
                    cert: self.cert.clone(),
                    pkey: kp.to_owned(),
                    attributes: self.attributes.clone(),
                    serial,
                };
                p12.get_pkcs12(password)
            })
        })
    }

    fn algorithm(&self) -> CertificateSigningMethod {
        CertificateSigningMethod::Https(self.algorithm)
    }

    fn get_snb(&self, _serial: Vec<u8>) -> Result<Vec<u8>, der::Error> {
        let x509 = self.x509_cert()?;
        Ok(x509.tbs_certificate.serial_number.as_bytes().to_vec())
    }

    fn contents(&self) -> Result<Vec<u8>, ()> {
        Ok(self.cert.to_owned())
    }

    fn sign(&self, data: &[u8]) -> Option<Signature> {
        let sig = self.keypair.as_ref()?.sign(data)?;
        Some(Signature::OidSignature(self.algorithm.oid(), sig))
    }

    fn x509_cert(&self) -> Result<x509_cert::Certificate, der::Error> {
        use der::Decode;
        x509_cert::Certificate::from_der(&self.cert)
    }
}

impl HttpsCertificate {
    /// Build a Self from an x509 certificate
    fn from_x509(x509: x509_cert::Certificate) -> Result<Self, CertificateLoadingError> {
        use der::Encode;
        Ok(Self {
            algorithm: x509.signature_algorithm.clone().try_into().map_err(|_e| {
                CertificateLoadingError::InvalidCert(x509.tbs_certificate.subject.to_string())
            })?,
            cert: x509.to_der().map_err(|_e| {
                CertificateLoadingError::InvalidCert(x509.tbs_certificate.subject.to_string())
            })?,
            keypair: None,
            attributes: Vec::new(),
        })
    }

    /// Get the der of this certificate together with the keypair that can sign with it
    ///
    /// rcgen 0.14 builds an [`rcgen::Issuer`] straight from a ca certificate and its signing
    /// key, so the certificate no longer has to be turned into parameters and re-created
    /// just to be named as an issuer.
    pub fn get_rcgen_cert_and_keypair(
        &self,
    ) -> Option<(
        rustls_pki_types::CertificateDer<'static>,
        &crate::hsm2::KeyPair,
    )> {
        let keypair = self.keypair()?;
        Some((
            rustls_pki_types::CertificateDer::from(self.cert.clone()),
            keypair,
        ))
    }

    /// Returns the keypair for this certificate, for use as an rcgen signing key
    pub fn keypair(&self) -> Option<&crate::hsm2::KeyPair> {
        self.keypair.as_ref().and_then(|a| {
            if let Keypair::Hsm(a) = a {
                Some(a)
            } else {
                todo!()
            }
        })
    }

    /// Attempt to get the private key
    pub fn get_private(&self) -> Option<&[u8]> {
        self.keypair.as_ref().and_then(|a| {
            if let Keypair::NotHsm(a) = a {
                Some(a.as_ref())
            } else {
                None
            }
        })
    }
}

/// An ssh certificate
#[derive(Clone, Debug)]
pub struct SshCertificate {
    /// The algorithm used for the certificate
    algorithm: SshSigningMethod,
    /// The keypair for the certificate
    keypair: Option<ssh_key::private::KeypairData>,
    /// The actual certificate
    cert: ssh_key::certificate::Certificate,
}

impl CertificateDataTrait for SshCertificate {
    fn hsm_label(&self) -> Option<String> {
        todo!()
    }

    fn erase_private_key(&mut self) {
        self.keypair.take();
    }

    fn public_pem(&self) -> Option<String> {
        self.cert.to_openssh().ok()
    }

    /// SSH certificates are not signed from an x509 certificate signing request, so the
    /// request parameters are used directly. See [`SshCertificate::sign_ssh_request`].
    fn sign_csr(
        &self,
        _csr: CaCertificateToBeSigned,
    ) -> Result<CaCertificate, CertificateSigningError> {
        Err(CertificateSigningError::UnableToSign)
    }

    fn get_attributes(&self) -> Vec<cert_common::pkcs12::BagAttribute> {
        todo!()
    }

    fn try_p12(&self, serial: Vec<u8>, password: &str) -> Option<Vec<u8>> {
        use ssh_encoding::Encode;
        let public_contents = self.cert.to_bytes().unwrap();
        if let Some(keypair) = &self.keypair {
            let mut con = Vec::new();
            keypair.encode(&mut con).ok()?;
            let p12: cert_common::pkcs12::Pkcs12 = cert_common::pkcs12::Pkcs12 {
                cert: public_contents,
                pkey: Zeroizing::new(con),
                attributes: Vec::new(),
                serial,
            };
            let p12_der = p12.get_pkcs12(password);
            Some(p12_der)
        } else {
            None
        }
    }

    fn algorithm(&self) -> CertificateSigningMethod {
        CertificateSigningMethod::Ssh(self.algorithm)
    }

    fn get_snb(&self, serial: Vec<u8>) -> Result<Vec<u8>, der::Error> {
        Ok(serial)
    }

    fn contents(&self) -> Result<Vec<u8>, ()> {
        Ok(self.cert.to_openssh().map_err(|_| ())?.as_bytes().to_vec())
    }

    fn sign(&self, data: &[u8]) -> Option<Signature> {
        todo!()
    }

    fn x509_cert(&self) -> Result<x509_cert::Certificate, der::Error> {
        todo!()
    }
}

impl SshCertificate {
    /// Construct a certificate
    pub fn new(
        algorithm: SshSigningMethod,
        keypair: Option<ssh_key::private::KeypairData>,
        cert: ssh_key::certificate::Certificate,
    ) -> Self {
        Self {
            algorithm,
            keypair,
            cert,
        }
    }

    /// Attempt to get the ssh private key for this certificate
    pub fn signer(&self) -> Option<ssh_key::PrivateKey> {
        ssh_key::PrivateKey::new(self.keypair.as_ref()?.to_owned(), "").ok()
    }

    /// Sign an ssh certificate request with the key of this certificate.
    ///
    /// The serial number is only stored in the certificate itself, the serial used to track
    /// the request and the resulting certificate in the storage medium is unchanged.
    pub fn sign_ssh_request(
        &self,
        request: &SshRequest,
        serial: &[u8],
        duration: time::Duration,
    ) -> Result<CaCertificate, CertificateSigningError> {
        let signer = self.signer().ok_or(CertificateSigningError::UnableToSign)?;
        let public = ssh_key::PublicKey::from_openssh(&request.pubkey)
            .map_err(|_| CertificateSigningError::UnableToSign)?;
        let cert_type = ssh_key::certificate::CertType::try_from(request.usage)
            .map_err(|_| CertificateSigningError::UnableToSign)?;

        let valid_after = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_err(|_| CertificateSigningError::UnableToSign)?
            .as_secs();
        let valid_before = valid_after + duration.whole_seconds() as u64;

        let mut builder = ssh_key::certificate::Builder::new_with_random_nonce(
            &mut rand::thread_rng(),
            public,
            valid_after,
            valid_before,
        )
        .map_err(|_| CertificateSigningError::UnableToSign)?;
        // Ssh serial numbers are 64 bit, so use the leading bytes of the request serial.
        let mut sn = [0u8; 8];
        let len = core::cmp::min(serial.len(), 8);
        sn[..len].copy_from_slice(&serial[..len]);
        builder
            .serial(u64::from_be_bytes(sn))
            .map_err(|_| CertificateSigningError::UnableToSign)?;
        builder
            .key_id(request.comment.clone())
            .map_err(|_| CertificateSigningError::UnableToSign)?;
        builder
            .cert_type(cert_type)
            .map_err(|_| CertificateSigningError::UnableToSign)?;
        if request.principals.is_empty() {
            // Without any principals the certificate would be a golden ticket, so ssh-key
            // requires this to be requested explicitly.
            builder
                .all_principals_valid()
                .map_err(|_| CertificateSigningError::UnableToSign)?;
        } else {
            for principal in &request.principals {
                builder
                    .valid_principal(principal.clone())
                    .map_err(|_| CertificateSigningError::UnableToSign)?;
            }
        }
        builder
            .comment(request.name.clone())
            .map_err(|_| CertificateSigningError::UnableToSign)?;

        let cert = builder
            .sign(&signer)
            .map_err(|_| CertificateSigningError::UnableToSign)?;

        // Only the public certificate is kept, the requester holds their own private key.
        let data = SshCertificate::new(self.algorithm, None, cert);
        let sn = data
            .get_snb(serial.to_vec())
            .map_err(|_| CertificateSigningError::UnableToSign)?;
        Ok(CaCertificate {
            medium: CaCertificateStorage::Nowhere,
            data: CertificateData::Ssh(data),
            name: request.name.clone(),
            serial: sn,
        })
    }
}

/// Represents a signature of a certificate
pub enum Signature {
    /// A signature with an oid
    OidSignature(Oid, Vec<u8>),
    /// Some other signature
    Other(Vec<u8>),
}

impl Signature {
    /// Get the oid, if applicable
    pub fn oid(&self) -> Option<Oid> {
        if let Signature::OidSignature(a, _b) = self {
            Some(a.to_owned())
        } else {
            None
        }
    }

    /// Get the signature value
    pub fn signature(&self) -> Vec<u8> {
        match self {
            Self::Other(o) => o.clone(),
            Self::OidSignature(_a, sig) => sig.clone(),
        }
    }
}

/// The trait commmon to all certificate data
#[enum_dispatch::enum_dispatch]
pub trait CertificateDataTrait {
    /// Try to get the hsm handle for the certificate
    fn hsm_label(&self) -> Option<String>;
    /// Erase the private key from the certificate
    fn erase_private_key(&mut self);
    /// Retrieve the certificate in pem format
    fn public_pem(&self) -> Option<String>;
    ///sign a certificate
    fn sign_csr(
        &self,
        csr: CaCertificateToBeSigned,
    ) -> Result<CaCertificate, CertificateSigningError>;
    /// Get the list of bag attributes for the certificate data
    fn get_attributes(&self) -> Vec<cert_common::pkcs12::BagAttribute>;
    /// Attempt to build a p12 document
    fn try_p12(&self, serial: Vec<u8>, password: &str) -> Option<Vec<u8>>;
    /// Get the algorithm
    fn algorithm(&self) -> CertificateSigningMethod;
    /// Retrieve the serial number as a vector
    fn get_snb(&self, serial: Vec<u8>) -> Result<Vec<u8>, der::Error>;
    /// Retrieve the contents of the certificate data in a storable format
    fn contents(&self) -> Result<Vec<u8>, ()>;
    /// Attempt to sign the specified data
    fn sign(&self, data: &[u8]) -> Option<Signature>;
    /// attempt to get an x509_cert object
    fn x509_cert(&self) -> Result<x509_cert::Certificate, der::Error>;
}

/// The kinds of certificates that can exist
#[derive(Clone, Debug)]
#[enum_dispatch::enum_dispatch(CertificateDataTrait)]
pub enum CertificateData {
    /// Data required for an https certificate
    Https(HttpsCertificate),
    /// Data required for an ssh certificate
    Ssh(SshCertificate),
}

impl CertificateData {
    /// Build a Self from an x509 certificate
    pub fn from_x509(x509: x509_cert::Certificate) -> Result<Self, CertificateLoadingError> {
        //TODO handle ssh certificates somehow
        let cert = HttpsCertificate::from_x509(x509)?;
        let cac = Self::Https(cert);
        Ok(cac)
    }
}

/// Represents a certificate that might be able to sign things
#[derive(Clone, Debug)]
pub struct CaCertificate {
    /// Where the certificate is stored
    pub medium: CaCertificateStorage,
    /// The certificate data
    data: CertificateData,
    /// The certificate name to use for storage
    pub name: String,
    /// The serial of the certificate
    pub serial: Vec<u8>,
}

impl CaCertificate {
    /// Erase the private key from the certificate
    pub fn erase_private_key(&mut self) {
        self.data.erase_private_key();
    }

    /// Try to get an x509 certificate
    pub fn x509_cert(&self) -> Result<x509_cert::Certificate, der::Error> {
        self.data.x509_cert()
    }

    /// Get the algorithm
    pub fn algorithm(&self) -> CertificateSigningMethod {
        self.data.algorithm()
    }

    /// Retrieve the certificate serial number
    pub fn get_snb(&self) -> Result<Vec<u8>, der::Error> {
        self.data.get_snb(self.serial.clone())
    }

    /// Retrieve the contents of the certificate data in a storable format
    pub fn contents(&self) -> Result<Vec<u8>, ()> {
        self.data.contents()
    }

    /// Attempt to build a p12 document
    pub fn try_p12(&self, password: &str) -> Option<Vec<u8>> {
        self.data.try_p12(self.serial.clone(), password)
    }

    /// Load an ssh certificate
    pub fn from_existing_ssh(
        medium: CaCertificateStorage,
        cert: SshCertificate,
        name: String,
        serial: Vec<u8>,
    ) -> Self {
        Self {
            medium,
            data: CertificateData::Ssh(cert),
            name,
            serial,
        }
    }

    /// Load a caCertificate instance from der data of the certificate
    pub fn from_existing_https(
        algorithm: HttpsSigningMethod,
        medium: CaCertificateStorage,
        der: &[u8],
        keypair: Keypair,
        name: String,
        _id: i64,
    ) -> Self {
        use der::Decode;
        let x509 = x509_cert::Certificate::from_der(der).unwrap();
        Self {
            medium,
            data: CertificateData::Https(HttpsCertificate {
                algorithm,
                cert: der.to_vec(),
                keypair: Some(keypair),
                attributes: vec![
                    BagAttribute::LocalKeyId(
                        x509.tbs_certificate.serial_number.as_bytes().to_vec(),
                    ),
                    BagAttribute::FriendlyName(name.clone()),
                ],
            }),
            name: name.clone(),
            serial: x509.tbs_certificate.serial_number.as_bytes().to_vec(),
        }
    }

    /// Get the list of attributes
    pub fn get_attributes(&self) -> Vec<cert_common::pkcs12::BagAttribute> {
        self.data.get_attributes()
    }

    /// Get the name of the certificate
    pub fn get_name(&self) -> String {
        self.name.to_owned()
    }

    /// Retrieve the certificate in pem format
    pub fn public_pem(&self) -> Option<String> {
        self.data.public_pem()
    }

    /// Save this certificate to the storage medium
    pub async fn save_to_medium(
        &self,
        ca: &mut Ca,
        password: &str,
    ) -> Result<(), CertificateSaveError> {
        self.medium
            .save_to_medium(ca, self.to_owned(), password)
            .await
    }

    /// Sign a csr with the certificate, if possible
    pub fn sign_csr(
        &self,
        mut csr: CaCertificateToBeSigned,
        ca: &Ca,
        serial: Vec<u8>,
        duration: time::Duration,
    ) -> Option<CaCertificate> {
        let the_csr = &mut csr.csr;
        let pkix = PkixAuthorityInfoAccess::new(ca.ocsp_urls.to_owned());
        let ocsp_data = pkix.der;
        let ocsp = rcgen::CustomExtension::from_oid_content(
            &OID_PKIX_AUTHORITY_INFO_ACCESS.components(),
            ocsp_data,
        );
        the_csr.params.custom_extensions.push(ocsp);

        the_csr.params.not_before = time::OffsetDateTime::now_utc();
        the_csr.params.not_after = the_csr.params.not_before + duration;
        let sn = rcgen::SerialNumber::from_slice(&serial);
        the_csr.params.serial_number = Some(sn);

        self.data.sign_csr(csr).ok()
    }

    /// Sign an ssh certificate request with this certificate, if it is able to
    pub fn sign_ssh_request(
        &self,
        request: &SshRequest,
        serial: &[u8],
        duration: time::Duration,
    ) -> Option<CaCertificate> {
        match &self.data {
            CertificateData::Ssh(cert) => cert.sign_ssh_request(request, serial, duration).ok(),
            CertificateData::Https(_) => None,
        }
    }

    /// Sign some data with the certificate, if possible
    pub async fn sign(&self, data: &[u8]) -> Option<Signature> {
        self.data.sign(data)
    }
}

/// Represents a domain and a subdomain for proxying
#[derive(
    Clone,
    Debug,
    Default,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
)]
pub struct ComplexName {
    #[PromptComment = "The domain name, such as example.com"]
    /// The domain name, such as example.com
    pub domain: String,
    #[PromptComment = "The subdomain, such as / or /asdf"]
    /// The subdomain, such as / or /asdf
    pub subdomain: String,
}

impl core::fmt::Display for ComplexName {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.domain)?;
        f.write_str(&self.subdomain)
    }
}

impl std::str::FromStr for ComplexName {
    type Err = ();

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let s = if let Some((a, b)) = s.split_once('/') {
            ComplexName {
                domain: a.to_string(),
                subdomain: format!("/{}", b),
            }
        } else {
            ComplexName {
                domain: s.to_string(),
                subdomain: "".to_string(),
            }
        };
        Ok(s)
    }
}

/// The options for setting up a reverse proxy that points to a server
/// This redirects http://example.com/asdf/pki to https://server_name/pki
#[derive(
    Clone,
    Debug,
    Default,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
)]
pub struct ProxyConfig {
    #[PromptComment = "The optional http port to use for proxies"]
    /// The public port number for http, 80 for the example (the default port for http)
    pub http_port: Option<u16>,
    #[PromptComment = "The optional https port to use for https proxies"]
    /// The public port number for https, 443 for the example (the default port for https)
    pub https_port: Option<u16>,
}

/// The configuration of a general pki instance.
#[derive(
    Clone,
    Debug,
    Default,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
)]
pub struct PkiConfigurationAnswers {
    /// The settings specified to run the pki service
    #[PromptComment = "Settings for the service"]
    pub service: crate::main_config::ServerConfigurationAnswers,
    #[PromptComment = "A list of local ca configurations"]
    /// List of local ca
    pub local_ca: userprompt::SelectedHashMap<LocalCaConfigurationAnswers>,
    #[PromptComment = "The optional password for the super-admin"]
    /// The provider for the super-admin key
    super_admin: Option<String>,
    #[PromptComment = "The name to use for the pki"]
    /// The name to use for the pki
    pub pki_name: String,
    /// security module configuration
    pub security_module: SecurityModuleConfiguration,
    /// Is tpm2 hardware required to setup the pki?
    #[cfg(feature = "tpm2")]
    pub tpm2_required: bool,
    /// The public name of the service, contains example.com/asdf for the example
    pub public_names: Vec<ComplexName>,
    /// The desired minimum debug level
    pub debug_level: Option<service::LogLevel>,
    /// The optional proxy configuration
    pub proxy_config: Option<ProxyConfig>,
    /// General settings
    pub general: GeneralSettings,
}

/// The configuration of a general pki instance.
#[derive(Clone, Debug, Default, serde::Deserialize, serde::Serialize)]
pub struct PkiConfiguration {
    /// The settings specified to run the pki service
    pub service: crate::main_config::ServerConfiguration,
    /// List of local ca
    pub local_ca: std::collections::HashMap<String, LocalCaConfiguration>,
    /// List of remote ca
    pub remote_ca: std::collections::HashMap<String, RemoteCaConfiguration>,
    /// The super-admin certificate provider
    pub super_admin: Option<String>,
    /// The name to use for the pki
    pub pki_name: String,
    /// security module configuration
    pub security_module: SecurityModuleConfiguration,
    /// Is tpm2 hardware required to setup the pki?
    #[cfg(feature = "tpm2")]
    pub tpm2_required: bool,
    /// The public name of the service, contains example.com/asdf for the example
    pub public_names: Vec<ComplexName>,
    /// The desired minimum debug level
    pub debug_level: Option<service::LogLevel>,
    /// The optional proxy configuration
    pub proxy_config: Option<ProxyConfig>,
    /// General settings
    pub general: GeneralSettings,
}

impl PkiConfiguration {
    /// Set the log level
    pub fn set_log_level(&self) {
        service::log::set_max_level(
            self.debug_level
                .as_ref()
                .unwrap_or(&service::LogLevel::Trace)
                .level_filter(),
        );
    }
}

impl From<PkiConfigurationAnswers> for PkiConfiguration {
    fn from(value: PkiConfigurationAnswers) -> Self {
        let map = value.local_ca.map().clone();
        let map2 = map
            .iter()
            .map(|(s, v)| {
                let v: LocalCaConfiguration = v.to_owned().into_config(&value);
                (s.to_owned(), v.to_owned())
            })
            .collect();
        Self {
            general: value.general.clone(),
            proxy_config: value.proxy_config,
            local_ca: map2,
            service: value.service.into(),
            super_admin: value.super_admin.clone(),
            pki_name: value.pki_name.clone(),
            remote_ca: HashMap::new(),
            debug_level: value.debug_level,
            public_names: value.public_names.clone(),
            security_module: value.security_module.clone(),
            #[cfg(feature = "tpm2")]
            tpm2_required: value.tpm2_required,
        }
    }
}

///A generic configuration for a pki or certificate authority.
#[derive(
    Clone,
    Debug,
    userprompt::Prompting,
    userprompt::EguiPrompting,
    serde::Deserialize,
    serde::Serialize,
    strum::EnumIter,
)]
pub enum PkiConfigurationEnumAnswers {
    #[PromptComment = "A generic pki configuration, you probably want this one"]
    /// A generic Pki configuration
    Pki(PkiConfigurationAnswers),
    #[PromptComment = "A local certificate authority configuration, use this one if you have already created your pki instance."]
    /// A certificate authority added after the fact
    AddedCa(LocalCaConfigurationAnswers),
    #[PromptComment = "Advanced: A remote certificate authority configuration to be paired with a Pki provider somewhere else"]
    /// A standard certificate authority configuration, paired with an external pki provider
    Ca {
        #[PromptComment = "The pki name for the ca to use"]
        /// The pki_name for the ca to use when generating urls
        pki_name: String,
        #[PromptComment = "The configuration data"]
        /// The configuration
        config: Box<StandaloneCaConfigurationAnswers>,
    },
}

impl Default for PkiConfigurationEnumAnswers {
    fn default() -> Self {
        Self::new()
    }
}

impl PkiConfigurationEnumAnswers {
    /// Construct a new ca, defaulting to a Pki configuration
    pub fn new() -> Self {
        Self::Pki(PkiConfigurationAnswers {
            general: GeneralSettings::default(),
            proxy_config: None,
            service: Default::default(),
            local_ca: Default::default(),
            super_admin: Default::default(),
            pki_name: Default::default(),
            debug_level: None,
            public_names: Vec::new(),
            security_module: SecurityModuleConfiguration::default(),
            #[cfg(feature = "tpm2")]
            tpm2_required: false,
        })
    }

    pub fn get_username(&self) -> Option<String> {
        match self {
            PkiConfigurationEnumAnswers::Pki(config) => config.service.username.clone(),
            PkiConfigurationEnumAnswers::AddedCa(_config) => None,
            PkiConfigurationEnumAnswers::Ca {
                pki_name: _,
                config,
            } => config
                .service
                .as_ref()
                .map(|s| s.username.clone())
                .flatten(),
        }
    }

    pub fn get_user_password(&self) -> Option<String> {
        match self {
            PkiConfigurationEnumAnswers::Pki(config) => config
                .service
                .password
                .as_ref()
                .map(|a| a.as_str().to_string()),
            PkiConfigurationEnumAnswers::AddedCa(config) => None,
            PkiConfigurationEnumAnswers::Ca { pki_name, config } => config
                .service
                .as_ref()
                .map(|s| s.password.as_ref().map(|a| a.as_str().to_string()))
                .flatten(),
        }
    }

    /// Makes extended configuration data, if applicable
    pub fn make_extended_config(&self) -> Option<crate::main_config::ExtendedConfiguration> {
        match self {
            PkiConfigurationEnumAnswers::Pki(config) => None,
            PkiConfigurationEnumAnswers::AddedCa(config) => {
                let e = crate::main_config::ExtendedConfiguration::ExtraPkiCaInstance {
                    name: todo!(),
                    instance: config.clone().into_local_config(),
                };
                Some(e)
            }
            PkiConfigurationEnumAnswers::Ca { pki_name, config } => None,
        }
    }

    /// Build a service config, if possible
    pub fn make_service_config(
        &self,
        service_args: Vec<String>,
        name: &str,
        path: std::path::PathBuf,
    ) -> Option<service::ServiceConfig> {
        if let Some(username) = self.get_username() {
            Some(service::ServiceConfig::new(
                service_args,
                format!("{} Iot Certificate Authority and Iot Manager", name),
                path,
                Some(username),
            ))
        } else {
            None
        }
    }

    /// Build an owner options struct
    pub fn build_owner_options(&self) -> Option<crate::ca::OwnerOptions> {
        let username = self.get_username();
        service::log::error!("Checking user {:?}", username);
        username.map(|u| {
            if u.is_empty() {
                panic!("Invalid empty user specified");
            }
            #[cfg(target_family = "unix")]
            let user_obj = match nix::unistd::User::from_name(&u) {
                Ok(Some(user)) => user,
                Ok(None) => panic!(
                    "Service user {u} does not exist; create the account before installing the service"
                ),
                Err(e) => panic!("Could not look up service user {u}: {e}"),
            };
            #[cfg(target_family = "unix")]
            let user_uid = user_obj.uid;

            #[cfg(target_family = "unix")]
            let options = crate::ca::OwnerOptions::new(user_uid.as_raw());
            #[cfg(target_family = "windows")]
            let options = crate::ca::OwnerOptions::new(&u);
            options
        })
    }
}

///A simplified form of PkiConfigurationEnum that just identifies the type
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub enum SimplifiedPkiConfigurationEnum {
    /// A generic Pki configuration
    Pki,
    /// A certificate authority added after the fact
    AddedCa,
    /// A standard certificate authority configuration
    Ca,
}

impl From<PkiConfigurationEnum> for SimplifiedPkiConfigurationEnum {
    fn from(value: PkiConfigurationEnum) -> Self {
        match value {
            PkiConfigurationEnum::Pki(pki_configuration) => SimplifiedPkiConfigurationEnum::Pki,
            PkiConfigurationEnum::AddedCa(local_ca_configuration) => {
                SimplifiedPkiConfigurationEnum::AddedCa
            }
            PkiConfigurationEnum::Ca(standalone_ca_configuration) => {
                SimplifiedPkiConfigurationEnum::Ca
            }
        }
    }
}

///A generic configuration for a pki or certificate authority.
#[derive(Clone, Debug, serde::Deserialize, serde::Serialize)]
pub enum PkiConfigurationEnum {
    /// A generic Pki configuration
    Pki(PkiConfiguration),
    /// A certificate authority added after the fact
    AddedCa(LocalCaConfiguration),
    /// A standard certificate authority configuration
    Ca(StandaloneCaConfiguration),
}

impl PkiConfigurationEnum {
    /// Initialize the hsm
    ///
    /// `config_key` is the key the configuration was unlocked with. A software security
    /// module uses it to encrypt the private keys it stores, so passing `None` leaves any
    /// key it generates in the clear.
    pub async fn init_hsm(
        &self,
        config_path: &PathBuf,
        name: &str,
        settings: &MainConfiguration,
        admin_csr: Option<&String>,
        config_key: Option<&Zeroizing<Vec<u8>>>,
    ) -> Result<Arc<crate::hsm2::SecurityModule>, PkiLoadError> {
        use crate::hsm2;
        let security_config = match self {
            PkiConfigurationEnum::Pki(c) => c.security_module.clone(),
            PkiConfigurationEnum::AddedCa(c) => c.security_module.clone(),
            PkiConfigurationEnum::Ca(c) => c.security_module.clone(),
        };
        match security_config {
            SecurityModuleConfiguration::Hardware {
                hsm_path_override,
                hsm_pin,
                hsm_pin2,
                hsm_slot,
            } => {
                let n = config_path.join(format!("{}-initialized", name));
                if !n.exists() {
                    let hsm2 = if let Some(hsm_t) = hsm2::Hsm::create(
                        hsm_path_override.as_ref().map(|a| a.to_path_buf()),
                        hsm_pin.zeroized_clone(),
                        hsm_pin2.zeroized_clone(),
                    ) {
                        hsm_t
                    } else {
                        service::log::error!("Failed to create the hardware security module");
                        return Err(PkiLoadError::HsmInitFailed("HSM ERROR 1".to_string()));
                    };

                    hsm2.list_certificates();

                    let hsm = Arc::new(hsm2::SecurityModule::Hardware(hsm2));

                    use tokio::io::AsyncWriteExt;
                    let _ca_instance = crate::ca::PkiInstance::init(
                        hsm.clone(),
                        &settings.pki,
                        &settings,
                        admin_csr,
                    )
                    .await?;
                    let mut f = tokio::fs::File::create(&n).await.unwrap();
                    f.write_all("".as_bytes())
                        .await
                        .expect("Failed to initialization file update");
                    Ok(hsm)
                } else {
                    let hsm2 = if let Some(hsm_t) = hsm2::Hsm::open(
                        hsm_slot.unwrap_or(0),
                        hsm_path_override.as_ref().map(|a| a.to_path_buf()),
                        hsm_pin2.zeroized_clone(),
                    ) {
                        hsm_t
                    } else {
                        service::log::error!("Failed to open the hardware security module");
                        return Err(PkiLoadError::HsmInitFailed("HSM ERROR 2".to_string()));
                    };

                    Ok(Arc::new(hsm2::SecurityModule::Hardware(hsm2)))
                }
            }
            SecurityModuleConfiguration::Software(p) => {
                let n = config_path.join(format!("{}-initialized", name));
                // Private keys are encrypted with the key that already protects the
                // configuration, so a stolen ssm directory is worth no more than a stolen
                // configuration file, and in a tpm2 deployment neither secret exists on
                // disk to be stolen in the first place.
                let ssm = match config_key {
                    Some(key) => Ssm::with_key(p.clone(), key.clone()),
                    None => {
                        service::log::warn!(
                            "No configuration key available, the software security module \
                             will store private keys in the clear"
                        );
                        Ssm::new(p.clone())
                    }
                };
                let ssm = Arc::new(hsm2::SecurityModule::Software(ssm));
                service::log::info!("Checking for {} existing", n.display());
                service::log::info!("Checking for {} existing", p.display());
                if !p.exists() {
                    std::fs::create_dir_all(&p).unwrap();
                }
                if !n.exists() {
                    service::log::info!("Creating ssm");
                    use tokio::io::AsyncWriteExt;
                    let _ca_instance = crate::ca::PkiInstance::init(
                        ssm.clone(),
                        &settings.pki,
                        &settings,
                        admin_csr,
                    )
                    .await
                    .inspect_err(|_| {
                        let _ = std::fs::remove_dir_all(&p);
                    })?;
                    let mut f = tokio::fs::File::create(&n).await.unwrap();
                    f.write_all("".as_bytes())
                        .await
                        .expect("Failed to initialization file update");
                }
                Ok(ssm)
            }
        }
    }

    /// Set the log level
    pub fn set_log_level(&self) {
        match self {
            PkiConfigurationEnum::AddedCa(ca) => {}
            PkiConfigurationEnum::Pki(pki) => pki.set_log_level(),
            PkiConfigurationEnum::Ca(config) => config.set_log_level(),
        }
    }

    /// Return the port number for the http server
    pub fn get_http_port(&self) -> Option<u16> {
        match self {
            PkiConfigurationEnum::AddedCa(ca) => None,
            PkiConfigurationEnum::Pki(pki) => pki.service.http.as_ref().map(|a| a.port),
            PkiConfigurationEnum::Ca(config) => config
                .service
                .as_ref()
                .map(|service| service.http.as_ref().map(|a| a.port))
                .flatten(),
        }
    }

    /// Return the port number for the https server
    pub fn get_https_port(&self) -> Option<u16> {
        match self {
            PkiConfigurationEnum::AddedCa(ca) => None,
            PkiConfigurationEnum::Pki(pki) => pki.service.https.as_ref().map(|a| a.port),
            PkiConfigurationEnum::Ca(config) => config
                .service
                .as_ref()
                .map(|service| service.https.as_ref().map(|a| a.port))
                .flatten(),
        }
    }

    // Get the public names if applicable
    pub fn get_public_names(&self) -> Vec<ComplexName> {
        match self {
            PkiConfigurationEnum::AddedCa(ca) => Vec::new(),
            PkiConfigurationEnum::Pki(pki) => pki.public_names.clone(),
            PkiConfigurationEnum::Ca(config) => config.public_names.clone(),
        }
    }

    // Get the general settings if applicable
    pub fn get_general_settings(&self) -> Option<crate::main_config::GeneralSettings> {
        match self {
            PkiConfigurationEnum::AddedCa(ca) => None,
            PkiConfigurationEnum::Pki(pki) => Some(pki.general.clone()),
            PkiConfigurationEnum::Ca(config) => Some(config.general.clone()),
        }
    }

    /// Create a PkiConfigurationEnum from configuration answers
    pub fn from_config(value: PkiConfigurationEnumAnswers) -> Self {
        match value {
            PkiConfigurationEnumAnswers::AddedCa(ca) => Self::AddedCa(ca.into_local_config()),
            PkiConfigurationEnumAnswers::Pki(pki) => Self::Pki(pki.into()),
            PkiConfigurationEnumAnswers::Ca { pki_name, config } => {
                let ca = StandaloneCaConfiguration::from(&config, pki_name);
                Self::Ca(ca)
            }
        }
    }

    /// Get the static root for the website
    pub fn get_static_root(&self) -> Option<String> {
        match self {
            Self::AddedCa(_) => None,
            Self::Pki(pki) => Some(pki.general.static_content.to_owned()),
            Self::Ca(ca) => Some(ca.general.static_content.to_owned()),
        }
    }

    /// Remove relative pathnames from all paths specified
    pub async fn remove_relative_paths(&mut self) {
        match self {
            PkiConfigurationEnum::AddedCa(ca) => {
                let _ = ca.path.remove_relative_paths().await;
            }
            PkiConfigurationEnum::Pki(pki) => {
                pki.service.remove_relative_paths().await;
                for (_k, a) in pki.local_ca.iter_mut() {
                    let _ = a.path.remove_relative_paths().await;
                }
            }
            PkiConfigurationEnum::Ca(ca) => {
                if let Some(service) = &mut ca.service {
                    service.remove_relative_paths().await;
                }
                let _ = ca.path.remove_relative_paths().await;
            }
        }
    }

    /// Build an nginx reverse proxy config
    fn nginx_reverse(&self, proxy: &ProxyConfig, config: &MainConfiguration) -> String {
        let mut contents = String::new();
        contents.push_str("#nginx reverse proxy settings\n");
        let location_name = if let PkiConfigurationEnum::Ca(ca) = self {
            format!("pki/{}", ca.name)
        } else {
            "".to_string()
        };
        let http = match self {
            PkiConfigurationEnum::Pki(pki_configuration) => &pki_configuration.service.http,
            PkiConfigurationEnum::AddedCa(local_ca_configuration) => &None,
            PkiConfigurationEnum::Ca(standalone_ca_configuration) => &standalone_ca_configuration
                .service
                .as_ref()
                .map(|service| service.http.clone())
                .flatten(),
        };
        let https = match self {
            PkiConfigurationEnum::Pki(pki_configuration) => &pki_configuration.service.https,
            PkiConfigurationEnum::AddedCa(local_ca_configuration) => &None,
            PkiConfigurationEnum::Ca(standalone_ca_configuration) => &standalone_ca_configuration
                .service
                .as_ref()
                .map(|service| service.https.clone())
                .flatten(),
        };
        let public_names = match self {
            PkiConfigurationEnum::Pki(pki_configuration) => &pki_configuration.public_names,
            PkiConfigurationEnum::AddedCa(local_ca_configuration) => &Vec::new(),
            PkiConfigurationEnum::Ca(standalone_ca_configuration) => {
                &standalone_ca_configuration.public_names
            }
        };
        if let Some(http_port) = proxy.http_port {
            for complex_name in public_names {
                contents.push_str("server {\n");
                contents.push_str(&format!("\tlisten {};\n", http_port));
                contents.push_str(&format!("\tserver_name {};\n", complex_name.domain));
                contents.push_str(&format!(
                    "\tlocation {}{} {{\n",
                    complex_name.subdomain, location_name
                ));
                if let Some(https) = &https {
                    if https.port == 443 {
                        contents.push_str("\t\tproxy_pass https://127.0.0.1/;\n");
                    } else {
                        contents.push_str(&format!(
                            "\t\tproxy_pass https://127.0.0.1:{}/;\n",
                            https.port
                        ));
                    }
                    if https.require_certificate {
                        contents.push_str("\t\tproxy_ssl_certificate /put/location/here;\n");
                        contents.push_str("\t\tproxy_ssl_certificate_key /put/location/here;\n");
                    }
                } else if let Some(http) = &http {
                    if http.port == 80 {
                        contents.push_str("\t\tproxy_pass http://127.0.0.1/;\n");
                    } else {
                        contents.push_str(&format!(
                            "\t\tproxy_pass http://127.0.0.1:{}/;\n",
                            http.port
                        ));
                    }
                }
                contents.push_str("\t}\n}\n\n");
            }
        }
        if let Some(https_port) = proxy.https_port {
            for complex_name in public_names {
                contents.push_str("server {\n");
                contents.push_str(&format!("\tlisten {} ssl;\n", https_port));
                contents.push_str(&format!("\tserver_name {};\n", complex_name.domain));
                contents.push_str("\tssl_certificate /put/location/here;\n");
                contents.push_str("\tssl_certificate_key /put/location/here;\n");
                contents.push_str("\tssl_verify_client optional;\n");
                contents.push_str(&format!(
                    "\tlocation {}{} {{\n",
                    complex_name.subdomain, location_name
                ));
                contents
                    .push_str("\t\tproxy_set_header SSL_CLIENT_CERT $ssl_client_escaped_cert;\n");
                if let Some(https) = &https {
                    if https.port == 443 {
                        contents.push_str("\t\tproxy_pass https://127.0.0.1/;\n");
                    } else {
                        contents.push_str(&format!(
                            "\t\tproxy_pass https://127.0.0.1:{}/;\n",
                            https.port
                        ));
                    }
                    if https.require_certificate {
                        contents.push_str("\t\tproxy_ssl_certificate /put/location/here;\n");
                        contents.push_str("\t\tproxy_ssl_certificate_key /put/location/here;\n");
                    }
                } else if let Some(http) = &http {
                    if http.port == 80 {
                        contents.push_str("\t\tproxy_pass http://127.0.0.1/;\n");
                    } else {
                        contents.push_str(&format!(
                            "\t\tproxy_pass http://127.0.0.1:{}/;\n",
                            http.port
                        ));
                    }
                }
                contents.push_str("\t}\n}\n\n");
            }
        }
        contents
    }

    /// Build a example config for reverse proxy if applicable
    pub fn reverse_proxy(&self, config: &MainConfiguration) -> Option<String> {
        let proxy_config = match self {
            PkiConfigurationEnum::Pki(pki_configuration) => &pki_configuration.proxy_config,
            PkiConfigurationEnum::AddedCa(local_ca_configuration) => &None,
            PkiConfigurationEnum::Ca(standalone_ca_configuration) => {
                &standalone_ca_configuration.proxy_config
            }
        };
        if let Some(proxy) = &proxy_config {
            match self {
                PkiConfigurationEnum::AddedCa(_) => None,
                PkiConfigurationEnum::Pki(_) => {
                    let mut contents = String::new();
                    contents.push_str(&self.nginx_reverse(proxy, config));
                    Some(contents)
                }
                PkiConfigurationEnum::Ca(ca) => {
                    let mut contents = String::new();
                    contents.push_str(&self.nginx_reverse(proxy, config));
                    Some(contents)
                }
            }
        } else {
            None
        }
    }

    /// The display name of the item for gui purposes
    pub fn display(&self) -> &str {
        match self {
            Self::Pki(_) => "Pki",
            Self::Ca(_) => "Remote Certificate Authority",
            Self::AddedCa(_) => "Local Certificate Authority",
        }
    }
}

/// A normal pki object, containing one or more Certificate authorities
#[derive(Debug)]
pub struct Pki {
    /// General settings
    pub general: crate::main_config::GeneralSettings,
    /// Settings for the database
    pub database: Option<crate::main_config::DatabaseSettings>,
    /// The public name of the service, contains example.com/asdf for the example
    pub public_names: Vec<ComplexName>,
    /// Settings for the http server
    pub http: Option<crate::main_config::HttpSettings>,
    /// Settings for the https server
    pub https: Option<crate::main_config::HttpsSettings>,
    /// All of the ca instances for the pki
    pub all_ca: HashMap<String, LocalOrRemoteCa>,
    /// The super-admin certificate
    pub super_admin: Option<CaCertificate>,
    /// The desired minimum debug level
    pub debug_level: Option<service::LogLevel>,
    /// Is tpm2 hardware required to setup the pki?
    #[cfg(feature = "tpm2")]
    pub tpm2_required: bool,
    /// The security module configuration
    pub security_module: SecurityModuleConfiguration,
}

/// Potential errors when loading a pki object
#[derive(Debug)]
pub enum PkiLoadError {
    /// An individual ca failed to load with the config data specified
    FailedToLoadCa(String, CaLoadError),
    /// A ca cannot be superior to itself
    CannotBeOwnSuperior(String),
    /// Failed to initialize the hsm
    HsmInitFailed(String),
}

/// Potential errors when loading a specific ca object
#[derive(Debug)]
pub enum CaLoadError {
    /// Error building the storage for the ca
    StorageError(StorageBuilderError),
    /// Error when loading certificates for the ca
    CertificateLoadingError(CertificateLoadingError),
    /// Superior ca is missing and is required
    SuperiorCaMissing,
    /// Failed to initialize the https certificate
    FailedToInitHttps,
    /// Failed to save a certificate
    FailedToSaveCertificate(String),
    /// Failed to create a needed keypair
    FailedToCreateKeypair(String),
    /// Failed to build ocsp responder url
    FailedToBuildOcspUrl,
    /// Failed to save to medium
    FailedToSaveToMedium(CertificateSaveError),
    /// General settings missing
    GeneralSettingsMissing,
    /// Failed to create admin certificate using external provider
    AdminCreationExternalFailed(String),
    /// Failed to validate the storage
    FailedToValidateStorage,
}

impl From<&CertificateLoadingError> for CaLoadError {
    fn from(value: &CertificateLoadingError) -> Self {
        Self::CertificateLoadingError(value.to_owned())
    }
}

impl Pki {
    /// Handle a local ca configuration, adding it to the local pki instance
    pub async fn handle_local_ca_configuration(
        hm: &mut HashMap<String, LocalOrRemoteCa>,
        name: &String,
        config: &LocalCaConfiguration,
        main_config: &crate::main_config::MainConfiguration,
        service: Option<&crate::main_config::ServerConfiguration>,
        hsm: &Arc<crate::hsm2::SecurityModule>,
        done: Option<&mut bool>,
    ) -> Result<(), PkiLoadError> {
        let ca_name =
            service.and_then(|s| s.https.as_ref().and_then(|h| h.certificate.create_by_ca()));

        if !hm.contains_key(name) {
            let config = &config.get_ca(name, main_config);
            let ca = crate::ca::Ca::init(
                hsm.clone(),
                config,
                config.inferior_to.as_ref().and_then(|n| hm.get_mut(n)),
                None,
            )
            .await;
            match ca {
                Ok(mut ca) => {
                    if let Some(ca_name) = &ca_name {
                        service::log::debug!(
                            "Checking if CA '{}' matches HTTPS CA name '{}'",
                            name,
                            ca_name
                        );
                        if ca_name == name {
                            service::log::info!("Creating HTTPS certificate for CA '{}'", name);
                            // Pass the service HTTPS config and public names to the CA for certificate creation
                            let service_https = service.and_then(|s| s.https.as_ref());
                            let public_names = main_config.pki.get_public_names();
                            ca.check_https_create_with_config(
                                hsm.clone(),
                                main_config,
                                service_https,
                                public_names,
                            )
                            .await
                            .map_err(|_| {
                                service::log::error!(
                                    "Failed to load ca due to https certificate creation"
                                );
                                PkiLoadError::FailedToLoadCa(
                                    name.to_owned(),
                                    CaLoadError::FailedToInitHttps,
                                )
                            })?;
                        }
                    } else {
                        service::log::debug!("No HTTPS CA name configured for service");
                    }
                    hm.insert(name.to_owned(), LocalOrRemoteCa::Local(ca));
                }
                Err(e) => match e {
                    CaLoadError::SuperiorCaMissing => {
                        if let Some(done) = done {
                            *done = false;
                        }
                    }
                    _ => {
                        service::log::error!("Failed to load ca 7 {} {:?}", name, e);
                        return Err(PkiLoadError::FailedToLoadCa(name.to_owned(), e));
                    }
                },
            }
        }
        Ok(())
    }

    /// Initialize a Pki instance with the specified configuration and options for setting file ownerships (as required).
    #[allow(dead_code)]
    pub async fn init(
        hsm: Arc<crate::hsm2::SecurityModule>,
        settings: &crate::ca::PkiConfiguration,
        main_config: &crate::main_config::MainConfiguration,
        admin_csr: Option<&String>,
    ) -> Result<Self, PkiLoadError> {
        let mut hm: HashMap<String, LocalOrRemoteCa> = std::collections::HashMap::new();
        loop {
            let mut done = true;
            for (name, config) in &settings.local_ca {
                Self::handle_local_ca_configuration(
                    &mut hm,
                    name,
                    config,
                    main_config,
                    Some(&settings.service),
                    &hsm,
                    Some(&mut done),
                )
                .await?;
            }
            if done {
                break;
            }
        }
        Ok(Self {
            debug_level: settings.debug_level.clone(),
            security_module: settings.security_module.clone(),
            #[cfg(feature = "tpm2")]
            tpm2_required: settings.tpm2_required,
            public_names: settings.public_names.clone(),
            database: settings.service.database.clone(),
            http: settings.service.http.clone(),
            https: settings.service.https.clone(),
            general: settings.general.clone(),
            all_ca: hm,
            super_admin: None,
        })
    }

    /// Load pki stuff
    #[allow(dead_code)]
    pub async fn load(
        hsm: Arc<crate::hsm2::SecurityModule>,
        settings: &crate::ca::PkiConfiguration,
        main_config: &MainConfiguration,
    ) -> Result<Self, PkiLoadError> {
        let mut hm: HashMap<String, LocalOrRemoteCa> = HashMap::new();
        for (name, config) in &settings.local_ca {
            let config = &config.get_ca(name, main_config);
            let ca = crate::ca::Ca::load(hsm.clone(), config)
                .await
                .map_err(|e| {
                    service::log::error!("Failed to load ca 8 {} {:?}", name, e);
                    PkiLoadError::FailedToLoadCa(name.to_owned(), e)
                })?;
            hm.insert(name.to_owned(), LocalOrRemoteCa::Local(ca));
        }
        let super_admin: Option<CaCertificate> = if let Some(sa) = &settings.super_admin {
            if let Some(ca) = hm.get_mut(sa) {
                match ca {
                    LocalOrRemoteCa::Local(ca) => {
                        let p = ca.admin_access.to_string();
                        Some(
                            ca.load_admin_cert(hsm.clone(), &p)
                                .await
                                .map(|a| a.to_owned())
                                .map_err(|e| {
                                    service::log::error!("Failed to load super admin {:?}", e);
                                    PkiLoadError::FailedToLoadCa(
                                        sa.to_owned(),
                                        CaLoadError::CertificateLoadingError(e.to_owned()),
                                    )
                                })?,
                        )
                    }
                    LocalOrRemoteCa::Remote => todo!(),
                }
            } else {
                None
            }
        } else {
            None
        };
        if let Some(sa) = &super_admin {
            for ca in hm.values_mut() {
                if let LocalOrRemoteCa::Local(ca) = ca {
                    ca.insert_super_admin(sa.to_owned());
                }
            }
        }
        let mut s: HashSet<String> = HashSet::new();
        //Add root authorities to the list first
        for (name, a) in settings.local_ca.iter() {
            if a.inferior_to.is_none() {
                s.insert(name.to_owned());
            }
        }
        let mut iter_count = 0;
        loop {
            service::log::info!(
                "Adding admin certificate for inferior certificates round {}",
                iter_count + 1
            );
            let mut iter_done = true;
            for (name, a) in settings.local_ca.iter() {
                if let Some(superior) = &a.inferior_to {
                    if superior == name {
                        service::log::error!("An authority cannot be superior to itself");
                        return Err(PkiLoadError::CannotBeOwnSuperior(name.to_owned()));
                    }
                    if s.contains(superior) {
                        let mut superiors = Vec::new();
                        let mut admin = None;
                        if let Some(sca) = hm.get(superior) {
                            superiors = sca.get_superior_admin();
                            admin = sca.admin().ok();
                        }
                        if let Some(current_ca) = hm.get_mut(name) {
                            service::log::info!("..{}", name);
                            for s in superiors {
                                current_ca.add_superior_admin(s);
                            }
                            if let Some(admin) = admin {
                                current_ca.add_superior_admin(admin.to_owned());
                            }
                            s.insert(name.to_owned());
                        }
                    } else {
                        iter_done = false;
                    }
                }
            }
            iter_count += 1;
            if iter_done {
                break;
            }
        }
        service::log::info!("Adding admin certificate for inferior certificates done");
        Ok(Self {
            debug_level: settings.debug_level.clone(),
            security_module: settings.security_module.clone(),
            #[cfg(feature = "tpm2")]
            tpm2_required: settings.tpm2_required,
            public_names: settings.public_names.clone(),
            database: settings.service.database.clone(),
            http: settings.service.http.clone(),
            https: settings.service.https.clone(),
            general: settings.general.clone(),
            all_ca: hm,
            super_admin,
        })
    }

    /// Retrieve the certificate authorities associated with verifying client certificates
    #[allow(dead_code)]
    pub async fn get_client_certifiers(
        &self,
    ) -> std::collections::hash_map::Values<'_, String, LocalOrRemoteCa> {
        self.all_ca.values()
    }
}

/// An instance of either a pki or ca.
/// TODO: Change this to a struct containing common data to both elements and an enum containing what is different
pub enum PkiInstance {
    /// A generic pki instance
    Pki(Pki),
    /// A single certificate authority instance
    Ca(Ca),
}

impl PkiInstance {
    /// The problems the `/health` endpoint should report, beyond the web layer
    /// answering at all.
    ///
    /// Every local authority's storage must answer a trivial query, and the https
    /// certificate the service would present must not be near expiry. Remote
    /// authorities are not checked because nothing can talk to them yet.
    ///
    /// Two weeks is the warning window for the certificate: long enough for an
    /// operator to replace it during working hours, short enough that a year-long
    /// certificate does not fill the log on a busy monitor.
    pub async fn health_problems(&self) -> Vec<String> {
        /// Days of certificate life remaining that still counts as healthy.
        const CERT_WARN_DAYS: i64 = 14;
        let mut problems = Vec::new();
        let mut cas: Vec<&Ca> = Vec::new();
        match self {
            PkiInstance::Pki(pki) => {
                for (_name, ca) in &pki.all_ca {
                    if let LocalOrRemoteCa::Local(ca) = ca {
                        cas.push(ca);
                    }
                }
            }
            PkiInstance::Ca(ca) => {
                cas.push(ca);
            }
        }
        for ca in cas {
            if let Err(e) = ca.storage_healthy().await {
                problems.push(e);
            }
        }
        let https = match self {
            PkiInstance::Pki(pki) => pki.https.as_ref(),
            PkiInstance::Ca(ca) => ca.https.as_ref(),
        };
        if let Some(https) = https {
            match https.certificate.days_until_expiry() {
                Ok(None) => {}
                Ok(Some(days)) => {
                    if days < CERT_WARN_DAYS {
                        problems.push(format!("the https certificate expires in {days} days"));
                    }
                }
                Err(e) => problems.push(format!("the https certificate: {e}")),
            }
        }
        problems
    }

    /// Builds a proxy map
    pub fn build_proxy_map(&self) -> HashMap<String, String> {
        let mut proxy_map = std::collections::HashMap::new();

        let public_names = match self {
            PkiInstance::Pki(pki) => &pki.public_names,
            PkiInstance::Ca(ca) => &ca.public_names,
        };
        for name in public_names {
            proxy_map.insert(name.domain.clone(), name.subdomain.clone());
        }
        proxy_map
    }

    /// Connects to the mysql server, if applicable
    ///
    /// Always returns `None` when the `mysql` backend is not compiled in.
    pub fn connect_to_mysql(&self) -> Option<crate::utility::MySqlPool> {
        #[cfg(not(feature = "mysql"))]
        {
            None
        }
        #[cfg(feature = "mysql")]
        {
            let mut mysql_pool = None;

            let database = match self {
                PkiInstance::Pki(pki) => &pki.database,
                PkiInstance::Ca(ca) => &ca.database,
            };

            if let Some(settings) = database {
                let mysql_conn_s = CaCertificateStorageBuilder::mysql_connection_string(settings);
                // The url carries the database password, so parse it without logging the
                // connection string itself, and never panic on a bad one.
                let mysql_opt = match mysql::Opts::from_url(mysql_conn_s.as_str()) {
                    Ok(opt) => opt,
                    Err(e) => {
                        service::log::error!("The mysql configuration is not a valid url: {e}");
                        return None;
                    }
                };
                let mysql_temp = mysql::Pool::new(mysql_opt);
                if let Err(e) = &mysql_temp {
                    service::log::error!("Error preparing the mysql pool: {e}");
                }
                mysql_pool = mysql_temp.ok();
                // Probe once, but a database that is merely down at this instant must not
                // take the process with it; every query path retries on its own.
                if let Some(pool) = mysql_pool.as_mut() {
                    match pool.get_conn() {
                        Ok(_) => service::log::info!("Connected to the mysql database"),
                        Err(e) => {
                            service::log::error!("Mysql is configured but not reachable: {e}")
                        }
                    }
                }
            }
            mysql_pool
        }
    }

    /// Checks an verifies that if an https server is required, that the certificate is also present
    pub fn check_for_existing_https_certificate(&self) {
        let https = match self {
            PkiInstance::Pki(pki) => &pki.https,
            PkiInstance::Ca(ca) => &ca.https,
        };
        if let Some(https) = https {
            if !https.certificate.exists() {
                service::log::error!("Failed to open https certificate");
                panic!("No https certificate to run with");
            }
        }
    }

    /// Get the static root for the webserver
    pub fn get_static_root(&self) -> String {
        match self {
            Self::Pki(pki) => pki.general.static_content.clone(),
            Self::Ca(ca) => ca.general.static_content.clone(),
        }
    }

    /// Set the shutdown for all pki
    pub fn set_shutdown(&mut self, sd: tokio::sync::mpsc::UnboundedSender<()>) {
        match self {
            PkiInstance::Pki(pki) => {
                for ca in pki.all_ca.values_mut() {
                    if let LocalOrRemoteCa::Local(ca) = ca {
                        ca.set_shutdown(sd.clone());
                    }
                }
            }
            PkiInstance::Ca(ca) => {
                ca.set_shutdown(sd);
            }
        }
    }

    /// Register all extra configurations present, each extra configuration represents a single server instance setup after the initial instance was setup
    pub async fn register_extra_configs(
        &mut self,
        extra_configs: Vec<crate::main_config::ExtendedConfiguration>,
        hsm: Arc<crate::hsm2::SecurityModule>,
        main_config: &crate::main_config::MainConfiguration,
    ) {
        if let PkiInstance::Pki(pki) = self {
            for config in extra_configs {
                match config {
                    crate::main_config::ExtendedConfiguration::ExtraPkiCaInstance {
                        name,
                        instance,
                    } => {
                        if let Err(e) = Pki::handle_local_ca_configuration(
                            &mut pki.all_ca,
                            &name,
                            &instance,
                            main_config,
                            None,
                            &hsm,
                            None,
                        )
                        .await
                        {
                            service::log::error!("Extra authority {name} failed to load: {e:?}");
                        }
                    }
                    crate::main_config::ExtendedConfiguration::ExtraPkiRemoteCaInstance {
                        name: _,
                        instance: _,
                    } => {}
                }
            }
        } else {
            if !extra_configs.is_empty() {
                unimplemented!();
            }
        }
    }

    /// Init a pki Instance from the given settings
    #[allow(dead_code)]
    pub async fn init(
        hsm: Arc<crate::hsm2::SecurityModule>,
        settings: &crate::ca::PkiConfigurationEnum,
        main_config: &crate::main_config::MainConfiguration,
        admin_csr: Option<&String>,
    ) -> Result<Self, PkiLoadError> {
        match settings {
            PkiConfigurationEnum::AddedCa(ca) => {
                todo!();
            }
            PkiConfigurationEnum::Pki(pki_config) => {
                let pki = crate::ca::Pki::init(hsm, pki_config, main_config, admin_csr).await?;
                Ok(Self::Pki(pki))
            }
            PkiConfigurationEnum::Ca(ca_config) => {
                let ca = ca_config.get_ca(main_config);
                let mut ca = match crate::ca::Ca::init(hsm.clone(), &ca, None, admin_csr).await {
                    Ok(a) => a,
                    Err(e) => {
                        service::log::error!("Failed to load ca 9 {:?}", e);
                        ca_config.get_ca(main_config).destroy_backend().await;
                        return Err(PkiLoadError::FailedToLoadCa("ca".to_string(), e));
                    }
                }; //TODO Use the proper ca superior object instead of None
                if let Some(service) = &ca_config.service {
                    if let Some(service_https) = service.https.as_ref() {
                        let public_names = main_config.pki.get_public_names();
                        ca.check_https_create_with_config(
                            hsm.clone(),
                            main_config,
                            Some(service_https),
                            public_names,
                        )
                        .await
                        .map_err(|_| {
                            service::log::error!("Failed to init https cert");
                            PkiLoadError::FailedToLoadCa(
                                "ca".to_string(),
                                CaLoadError::FailedToInitHttps,
                            )
                        })?;
                    }
                }
                Ok(Self::Ca(ca))
            }
        }
    }

    /// Load an instance of self from the settings.
    #[allow(dead_code)]
    pub async fn load(
        hsm: Arc<crate::hsm2::SecurityModule>,
        settings: &crate::MainConfiguration,
    ) -> Result<Self, PkiLoadError> {
        match &settings.pki {
            PkiConfigurationEnum::AddedCa(ca) => {
                todo!();
            }
            PkiConfigurationEnum::Pki(pki_config) => {
                let pki = crate::ca::Pki::load(hsm, &pki_config, settings).await?;
                Ok(Self::Pki(pki))
            }
            PkiConfigurationEnum::Ca(ca_config) => {
                let ca_config = &ca_config.get_ca(settings);
                let ca = Ca::load(hsm, ca_config).await.map_err(|e| {
                    service::log::error!("Failed to load ca 10 {:?}", e);
                    PkiLoadError::FailedToLoadCa("ca".to_string(), e)
                })?;
                Ok(Self::Ca(ca))
            }
        }
    }
}

/// The structure containing revokation data for a certificate
pub struct RevokeData {
    /// The raw revoked info data
    pub data: ocsp::response::RevokedInfo,
    /// More usable form of when the certificate was revoked
    pub revoked: chrono::DateTime<chrono::Utc>,
}

fn match_crl_reason(cr: i32) -> Option<ocsp::response::CrlReason> {
    match cr {
        0 => Some(ocsp::response::CrlReason::OcspRevokeUnspecified),
        1 => Some(ocsp::response::CrlReason::OcspRevokeKeyCompromise),
        2 => Some(ocsp::response::CrlReason::OcspRevokeCaCompromise),
        3 => Some(ocsp::response::CrlReason::OcspRevokeAffChanged),
        4 => Some(ocsp::response::CrlReason::OcspRevokeSuperseded),
        5 => Some(ocsp::response::CrlReason::OcspRevokeCessOperation),
        6 => Some(ocsp::response::CrlReason::OcspRevokeCertHold),
        8 => Some(ocsp::response::CrlReason::OcspRevokeRemoveFromCrl),
        9 => Some(ocsp::response::CrlReason::OcspRevokePrivWithdrawn),
        10 => Some(ocsp::response::CrlReason::OcspRevokeAaCompromise),
        _ => None,
    }
}

impl TryFrom<DbEntry<'_>> for RevokeData {
    type Error = DbError;
    fn try_from(value: DbEntry<'_>) -> Result<Self, Self::Error> {
        let ts: String = value.row_data.get(0)?;
        let tsa: Vec<u32> = ts.split(';').map(|a| a.parse::<u32>().unwrap()).collect();
        let tstring = format!(
            "{:04};{:02};{:02};{:02};{:02};{:02}",
            tsa[0], tsa[1], tsa[2], tsa[3], tsa[4], tsa[5]
        );
        let datetime = chrono::NaiveDateTime::parse_from_str(&tstring, "%Y;%m;%d;%H;%M;%S")
            .unwrap()
            .and_utc();
        let t = ocsp::common::asn1::GeneralizedTime::new(
            tsa[0] as i32,
            tsa[1],
            tsa[2],
            tsa[3],
            tsa[4],
            tsa[5],
        )
        .unwrap();
        let cr = value.row_data.get(1)?;
        let r = match_crl_reason(cr);
        Ok(Self {
            data: ocsp::response::RevokedInfo::new(t, r),
            revoked: datetime.into(),
        })
    }
}

/// An intermediate object used by the pki to keep track of local and remote ca instances
///
/// # The `Remote` variant is never constructed
///
/// Talking to an authority running on another server is unimplemented, so nothing builds this
/// variant today and every `Remote` arm in the crate is unreachable. That is worth stating
/// plainly, because those arms are written as `todo!()`: they panic. They are not a live denial
/// of service while nothing constructs the variant, but the moment remote support lands every
/// one of them becomes a panic on a request path, which drops the connection in the dedicated
/// server and kills the process under cgi.
///
/// Whoever implements `Remote` therefore has to replace those arms with real behaviour or with
/// an error the handler can render. Do not add new `todo!()` arms, and do not assume the
/// existing ones are safe because nothing hits them yet.
#[derive(Debug)]
pub enum LocalOrRemoteCa {
    /// A local ca
    Local(Ca),
    /// A remote ca
    Remote,
}

impl LocalOrRemoteCa {
    /// Retrieve a copy of all superior admin certificates, used for building the proper chain of superior admin certificates.
    pub fn get_superior_admin(&self) -> Vec<CaCertificate> {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.get_superior_admin(),
            LocalOrRemoteCa::Remote => todo!(),
        }
    }

    /// Get the dates the ca is valid
    pub fn get_validity(&self) -> Option<x509_cert::time::Validity> {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.get_validity(),
            LocalOrRemoteCa::Remote => todo!(),
        }
    }

    /// Retrieve the sign method for the ca
    pub fn sign_method(&self) -> CertificateSigningMethod {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.config.sign_method,
            LocalOrRemoteCa::Remote => todo!(),
        }
    }

    /// Add an admin certificate from a superior certificate authority. A superior authority is one that is directly or indirectly responsible for creating this authority.
    pub fn add_superior_admin(&mut self, admin: CaCertificate) {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.add_superior_admin(admin),
            LocalOrRemoteCa::Remote => todo!(),
        }
    }

    /// Get a new request id, if possible
    pub async fn get_new_request_id(&mut self) -> Option<i64> {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.get_new_request_id().await,
            LocalOrRemoteCa::Remote => todo!(),
        }
    }

    /// Get a copy of the admin certificate
    pub fn admin(&self) -> Result<CaCertificate, CertificateLoadingError> {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.admin.clone(),
            LocalOrRemoteCa::Remote => todo!(),
        }
    }

    /// Get a copy of the root certificate
    pub fn root_cert(&self) -> Result<CaCertificate, CertificateLoadingError> {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.root_cert.clone(),
            LocalOrRemoteCa::Remote => todo!(),
        }
    }

    /// Get a reference to the root certificate
    pub fn root_cert_ref(&self) -> Result<&CaCertificate, &CertificateLoadingError> {
        match self {
            LocalOrRemoteCa::Local(ca) => ca.root_cert.as_ref(),
            LocalOrRemoteCa::Remote => todo!(),
        }
    }
}

/// The actual ca object
#[derive(Debug)]
pub struct Ca {
    /// General settings
    pub general: crate::main_config::GeneralSettings,
    /// Settings for the database
    pub database: Option<crate::main_config::DatabaseSettings>,
    /// The public name of the service, contains example.com/asdf for the example
    pub public_names: Vec<ComplexName>,
    /// Settings for the http server
    pub http: Option<crate::main_config::HttpSettings>,
    /// Settings for the https server
    pub https: Option<crate::main_config::HttpsSettings>,
    /// Where certificates are stored
    pub medium: CaCertificateStorage,
    /// Represents the root certificate for the ca
    pub root_cert: Result<CaCertificate, CertificateLoadingError>,
    /// Represents the certificate for signing ocsp responses
    pub ocsp_signer: Result<CaCertificate, CertificateLoadingError>,
    /// The administrator certificate
    pub admin: Result<CaCertificate, CertificateLoadingError>,
    /// The super-admin certificate
    pub super_admin: Option<CaCertificate>,
    /// Admin certificates for superior authorities
    pub admin_authorities: Vec<CaCertificate>,
    /// The urls for the ca
    pub ocsp_urls: Vec<String>,
    /// The access token for the admin certificate
    pub admin_access: zeroize::Zeroizing<String>,
    /// The configuration used to create this ca
    pub config: CaConfiguration,
    /// The optional shutdown message sender
    pub shutdown: Option<tokio::sync::mpsc::UnboundedSender<()>>,
    /// The desired minimum debug level
    pub debug_level: Option<service::LogLevel>,
    /// Is tpm2 hardware required to setup the pki?
    #[cfg(feature = "tpm2")]
    pub tpm2_required: bool,
    /// Security module configuration
    security_configuration: Option<SecurityModuleConfiguration>,
}

/// The data submitted by the user or admin for revoking a certificate
pub struct RevokeFormData {
    /// The serial of the certificate to revoke
    pub serial: Vec<u8>,
    /// The numeric code for revoking the certificate. see RFC 5280 or ocsp::response::CrlReason
    pub reason: u8,
}

/// A structure holding the raw der contents of a certificate, like CertificateInfo
pub struct RawCertificateInfo {
    /// The certificate in der format
    pub cert: Vec<u8>,
    /// The serial number of the certificate
    pub serial: Vec<u8>,
    /// The revocation status
    pub revoked: Option<RevokeData>,
}

/// A structure used when iterating over certificates for the front end
pub struct CertificateInfo {
    /// The id of the certificate
    pub id: i64,
    /// The certificate
    pub cert: x509_cert::certificate::CertificateInner,
    /// The serial number of the certificate
    pub serial: Vec<u8>,
    /// The revocation status
    pub revoked: Option<ocsp::response::CrlReason>,
}

/// A structure containining the things that might be searched for in a certificate
#[derive(Debug, Default)]
pub struct CertificateSearchable {
    /// THe CN field of the subject
    common_name: Option<String>,
    /// The country field
    country: Option<String>,
    /// the state field
    state: Option<String>,
    /// The locality field
    locality: Option<String>,
    /// The organization field
    organization: Option<String>,
    /// The organizational unit field
    ou: Option<String>,
}

impl TryFrom<&x509_cert::Certificate> for CertificateSearchable {
    type Error = String;
    fn try_from(value: &x509_cert::Certificate) -> Result<Self, Self::Error> {
        let s = &value.tbs_certificate.subject;
        let mut searchable = CertificateSearchable::default();
        for item in &s.0 {
            for l in item.0.iter() {
                let v = String::from_utf8(l.value.value().to_vec());
                if l.oid
                    == cert_common::oid::Oid::from_const(
                        const_oid::ObjectIdentifier::from_arcs([2, 5, 4, 3]).unwrap(),
                    )
                    .to_const()
                {
                    searchable.common_name = v.ok();
                } else if l.oid
                    == cert_common::oid::Oid::from_const(
                        const_oid::ObjectIdentifier::from_arcs([2, 5, 4, 6]).unwrap(),
                    )
                    .to_const()
                {
                    searchable.country = v.ok();
                } else if l.oid
                    == cert_common::oid::Oid::from_const(
                        const_oid::ObjectIdentifier::from_arcs([2, 5, 4, 8]).unwrap(),
                    )
                    .to_const()
                {
                    searchable.state = v.ok();
                } else if l.oid
                    == cert_common::oid::Oid::from_const(
                        const_oid::ObjectIdentifier::from_arcs([2, 5, 4, 7]).unwrap(),
                    )
                    .to_const()
                {
                    searchable.locality = v.ok();
                } else if l.oid
                    == cert_common::oid::Oid::from_const(
                        const_oid::ObjectIdentifier::from_arcs([2, 5, 4, 10]).unwrap(),
                    )
                    .to_const()
                {
                    searchable.organization = v.ok();
                } else if l.oid
                    == cert_common::oid::Oid::from_const(
                        const_oid::ObjectIdentifier::from_arcs([2, 5, 4, 11]).unwrap(),
                    )
                    .to_const()
                {
                    searchable.ou = v.ok();
                } else {
                    if let Ok(v) = v {
                        return Err(format!("UNHANDLED OID: {} - {}", l.oid, v));
                    } else {
                        return Err(format!("UNHANDLED OID: {} - ?", l.oid));
                    }
                }
            }
        }
        Ok(searchable)
    }
}

impl Ca {
    /// Set the shutdown sender
    pub fn set_shutdown(&mut self, sd: tokio::sync::mpsc::UnboundedSender<()>) {
        self.shutdown = Some(sd);
    }

    /// Get the current user details, serial number and subject must be valid
    pub async fn get_current_user(&self, s: &crate::utility::UserCerts) -> Option<i64> {
        let certs = s.all_certs();
        let cert = certs.first();
        if let Some(cert) = cert {
            let serial = cert.tbs_certificate.serial_number.as_bytes();
            if let Ok(MaybeError::Ok((id, dcert))) = self.get_cert_id_with_serial(serial).await {
                if same_certificate(&dcert, cert) {
                    return Some(id);
                } else {
                    service::log::error!("Subjects dont match");
                }
            } else {
                service::log::error!("Serial {serial:X?} does not exist");
            }
        } else {
            service::log::error!("No user cert to do lookup with");
        }
        None
    }

    /// Save a new applet to the database
    pub async fn insert_new_applet(
        &mut self,
        applet: crate::applets::AppletInstance,
    ) -> Result<usize, ()> {
        self.medium.insert_new_applet(applet).await
    }

    /// Determine if the specified user belongs in the specified group
    pub async fn does_userid_belong_in_group(&self, id: usize, group: &str) -> bool {
        todo!();
        false
    }

    /// Get the applet specific table name
    pub fn get_applet_specific_table_name(&self, appletid: i64, name: &str) -> String {
        format!("applet_{}_{}", appletid, name)
    }

    pub async fn revoke_certificate(&mut self, form: RevokeFormData) -> Result<(), ()> {
        let (id, _) = match self.get_cert_id_with_serial(&form.serial).await {
            Ok(MaybeError::Ok(a)) => a,
            _ => return Err(()),
        };
        let date = chrono::Utc::now();
        let dates = format!(
            "{};{};{};{};{};{}",
            date.year(),
            date.month(),
            date.day(),
            date.hour(),
            date.minute(),
            date.second()
        );
        self.medium
            .execute(
                "INSERT INTO revoked (id, date, reason) VALUES (?, ?, ?)",
                &[
                    DbValue::int(id),
                    DbValue::Text(dates),
                    DbValue::int(form.reason),
                ],
            )
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// Check to see if the https certifiate should be created
    pub async fn check_https_create(
        &mut self,
        hsm: Arc<crate::hsm2::SecurityModule>,
        main_config: &crate::main_config::MainConfiguration,
    ) -> Result<(), ()> {
        service::log::debug!(
            "check_https_create called with {} public names",
            self.public_names.len()
        );
        self.create_https_certificate(
            hsm.clone(),
            self.public_names.iter().map(|a| a.to_string()).collect(),
            None,
        )
        .await?;
        Ok(())
    }

    /// Check to see if the https certificate should be created, with optional service HTTPS config
    pub async fn check_https_create_with_config(
        &mut self,
        hsm: Arc<crate::hsm2::SecurityModule>,
        main_config: &crate::main_config::MainConfiguration,
        service_https: Option<&crate::main_config::HttpsSettings>,
        public_names: Vec<ComplexName>,
    ) -> Result<(), ()> {
        // Use provided public names if not empty, otherwise fall back to self.public_names
        let names_to_use = if !public_names.is_empty() {
            public_names
        } else {
            self.public_names.clone()
        };
        service::log::debug!(
            "check_https_create_with_config called with {} public names, service_https: {:?}",
            names_to_use.len(),
            service_https.is_some()
        );
        self.create_https_certificate(
            hsm.clone(),
            names_to_use.iter().map(|a| a.to_string()).collect(),
            service_https,
        )
        .await?;
        Ok(())
    }

    /// Create the required https certificate
    pub async fn create_https_certificate(
        &mut self,
        _hsm: Arc<crate::hsm2::SecurityModule>,
        https_names: Vec<String>,
        service_https: Option<&crate::main_config::HttpsSettings>,
    ) -> Result<(), ()> {
        let mut stuff = None;
        service::log::debug!(
            "create_https_certificate: checking HTTPS config, self.https={:?}, service_https={:?}",
            self.https.is_some(),
            service_https.is_some()
        );
        // Use service_https if provided (for PKI setups), otherwise use self.https (for standalone CA)
        let https = service_https.or(self.https.as_ref());
        if let Some(https) = https {
            service::log::debug!("HTTPS config exists, checking for certificate path");
            if let Some(destination) = https.certificate.pathbuf() {
                service::log::debug!("Certificate destination path: {:?}", destination);
                let password = https.certificate.password().unwrap();
                service::log::info!("Generating an https certificate for web operations");
                let key_usage_oids = vec![OID_EXTENDED_KEY_USAGE_SERVER_AUTH.to_owned()];
                let extensions =
                    vec![
                        cert_common::CsrAttribute::build_extended_key_usage(key_usage_oids)
                            .to_custom_extension()
                            .unwrap(),
                    ];

                let id = self.get_new_request_id().await.unwrap();
                let algorithm = {
                    let root_cert = self.root_cert.as_ref().unwrap();
                    root_cert.algorithm()
                };
                if let CertificateSigningMethod::Https(m) = algorithm {
                    let https_options = SigningRequestParams {
                        hsm: None, //TODO put in the hsm object when support is there for using an https certificate with external private key
                        t: m,
                        name: "https".to_string(),
                        common_name: "HTTPS Server".to_string(),
                        names: https_names,
                        extensions,
                        id,
                        days_valid: self.config.days, //TODO figure out a method to renew the https certificate automaticcally
                    };
                    let csr = https_options.generate_request();
                    let root_cert = self.root_cert.as_ref().unwrap();
                    let (snb, _sn) = CaCertificateToBeSigned::calc_sn();
                    let mut cert = root_cert
                        .sign_csr(
                            csr,
                            self,
                            snb.to_vec(),
                            time::Duration::days(self.config.days as i64),
                        )
                        .unwrap();
                    cert.medium = self.medium.clone();
                    stuff = Some((id, cert, snb, password.to_owned(), destination));
                }
            }
        }
        if let Some((id, cert, snb, password, destination)) = stuff {
            service::log::info!("Saving HTTPS certificate to {:?}", destination);
            self.save_user_cert(id, &cert.contents().map_err(|_| ())?, Some(&snb))
                .await;
            let p12 = cert.try_p12(&password).unwrap();
            tokio::fs::write(&destination, p12).await.unwrap();
            service::log::info!(
                "HTTPS certificate successfully written to {:?}",
                destination
            );
        } else {
            service::log::debug!("No HTTPS certificate to create");
        }
        Ok(())
    }

    /// Create a Self from the application configuration
    pub async fn init_from_config(
        settings: &crate::ca::CaConfiguration,
    ) -> Result<Self, CaLoadError> {
        match settings.path.exists().await {
            Some(true) => {
                return Err(CaLoadError::StorageError(
                    StorageBuilderError::AlreadyExists,
                ))
            }
            // The storage is not known to be empty. Creating over an authority that is
            // already there fails, and the cleanup done after that failure would remove it,
            // so an unknown answer stops the build rather than being treated as a no.
            None => {
                return Err(CaLoadError::StorageError(
                    StorageBuilderError::UnableToVerifyStorage,
                ))
            }
            Some(false) => {}
        }
        let medium = settings
            .path
            .build()
            .await
            .map_err(|e| CaLoadError::StorageError(e));
        let mut medium = match medium {
            Ok(m) => m,
            Err(e) => {
                settings.destroy_backend().await;
                return Err(e);
            }
        };
        let a = medium.init(settings).await;
        if a.is_err() {
            settings.destroy_backend().await;
        }
        a.map_err(|_| CaLoadError::StorageError(StorageBuilderError::FailedToInitStorage))?;
        Ok(Self {
            public_names: settings.public_names.clone(),
            database: settings.database.clone(),
            http: settings.http.clone(),
            https: settings.https.clone(),
            general: settings
                .general
                .clone()
                .ok_or(CaLoadError::GeneralSettingsMissing)?,
            medium,
            root_cert: Err(CertificateLoadingError::DoesNotExist("root".to_string())),
            ocsp_signer: Err(CertificateLoadingError::DoesNotExist("ocsp".to_string())),
            admin: Err(CertificateLoadingError::DoesNotExist("admin".to_string())),
            ocsp_urls: Self::get_ocsp_urls(settings)
                .map_err(|_| CaLoadError::FailedToBuildOcspUrl)?,
            admin_access: Zeroizing::new(settings.admin_access_password.to_string()),
            config: settings.to_owned(),
            super_admin: None,
            admin_authorities: Vec::new(),
            shutdown: None,
            debug_level: settings.debug_level.clone(),
            security_configuration: settings.security_config.clone(),
            #[cfg(feature = "tpm2")]
            tpm2_required: settings.tpm2_required,
        })
    }

    /// Retrieve the certificate with the internal id of the certificate
    pub async fn get_cert_with_id(
        &self,
        id: i64,
    ) -> MaybeError<x509_cert::Certificate, ocsp::response::RevokedInfo> {
        if matches!(self.medium, CaCertificateStorage::Nowhere) {
            return MaybeError::None;
        }
        let cert_id: Result<Vec<u8>, DbError> = self
            .medium
            .query_scalar("SELECT der FROM certs WHERE id=?", &[DbValue::int(id)])
            .await;

        let revoke_query = self
            .medium
            .query_one(
                "SELECT date, reason FROM revoked WHERE id=?",
                &[DbValue::int(id)],
            )
            .await
            .and_then(|row| RevokeData::try_from(DbEntry::new(&row)));

        match cert_id {
            Ok(c) => match revoke_query {
                Ok(revoked) => MaybeError::Err(revoked.data),
                Err(_) => {
                    use der::Decode;
                    let cert = x509_cert::Certificate::from_der(&c);
                    match cert {
                        Ok(cert) => {
                            service::log::info!("Found the cert");
                            MaybeError::Ok(cert)
                        }
                        Err(_e) => MaybeError::None,
                    }
                }
            },
            Err(e) => {
                service::log::error!("Did not find the cert {:?}", e);
                MaybeError::None
            }
        }
    }

    /// Add the specified user to the specified applet group
    pub async fn delete_user_by_serial_from_applet_group(
        &mut self,
        serial: &[u8],
        appletid: i64,
        groupname: String,
    ) {
        // Membership is managed by identity rather than by whether the certificate is still
        // trusted, so the id is looked up directly. A revoked user still has to be removable
        // from the groups they belonged to.
        if let Some(userid) = self.get_id_from_serial(serial.to_vec()).await {
            self.medium
                .execute(
                    "DELETE FROM group_membership WHERE userid=? AND appletid=? AND groupname=?",
                    &[
                        DbValue::int(userid),
                        DbValue::int(appletid),
                        DbValue::Text(groupname),
                    ],
                )
                .await
                .expect("Failed to remove group membership");
        }
    }

    /// Run a statement that counts rows.
    ///
    /// A ca stored nowhere has nothing to count.
    async fn count(&self, sql: &str) -> i64 {
        if matches!(self.medium, CaCertificateStorage::Nowhere) {
            return 0;
        }
        self.medium
            .query_scalar::<i64>(sql, &[])
            .await
            .expect("Failed")
    }

    /// Get the number of non-revoked certificates
    pub async fn count_nonrevoked_certs(&self) -> i64 {
        self.count("SELECT COUNT(*) from certs LEFT JOIN revoked on certs.id=revoked.id WHERE revoked.reason IS NULL")
            .await
    }

    /// Get the number of pending csr
    pub async fn count_pending_csr(&self) -> i64 {
        self.count("SELECT COUNT(*) from csr WHERE done <> 1").await
    }

    /// Returns the count of active and expiring soon certificates
    pub async fn count_active_and_expiring_soon_certs(
        &self,
        within: std::time::Duration,
    ) -> (i64, i64) {
        let total = self.count_issued_certs().await;
        let mut active = 0;
        let mut expiring_soon = 0;
        self.certificate_processing(total, 0, |c| {
            let t1 = c.cert.tbs_certificate.validity.not_before.to_system_time();
            let t3 = c.cert.tbs_certificate.validity.not_after.to_system_time();
            let t2 = t3 - within;
            let now = std::time::SystemTime::now();
            if now.duration_since(t1).is_ok() && t3.duration_since(now).is_ok() {
                if c.revoked.is_none() {
                    active += 1;
                }
            }
            if now > t2 && now < t3 {
                expiring_soon += 1;
            }
        })
        .await;
        (active, expiring_soon)
    }

    /// Returns the count of recently issued certificates
    pub async fn count_recently_issued_certs(&self, within: std::time::Duration) -> i64 {
        let total = self.count_issued_certs().await;
        let mut a = 0;
        self.certificate_processing(total, 0, |c| {
            let t1 = c.cert.tbs_certificate.validity.not_before.to_system_time();
            let t3 = c.cert.tbs_certificate.validity.not_after.to_system_time();
            let t2 = t3 - within;
            let now = std::time::SystemTime::now();
            if now > t1 {
                if let Ok(d) = now.duration_since(t1) {
                    if d < within {
                        a += 1;
                    }
                }
            }
        })
        .await;
        a
    }

    /// Get the number of rejected csr
    pub async fn count_rejected_csr(&self) -> i64 {
        self.count("SELECT COUNT(*) from csr WHERE done = 1 AND rejection IS NOT NULL")
            .await
    }

    /// Get the number of csr
    pub async fn count_all_csr(&self) -> i64 {
        self.count("SELECT COUNT(*) from csr").await
    }

    /// Get the number of rejected csr
    pub async fn count_approved_csr(&self) -> i64 {
        self.count("SELECT COUNT(*) from csr WHERE done = 1 AND rejection IS NULL")
            .await
    }

    /// Get the number of issued certificates
    pub async fn count_issued_certs(&self) -> i64 {
        self.count("SELECT COUNT(*) from certs").await
    }

    /// Add the specified user to the specified applet group
    pub async fn add_user_by_serial_to_applet_group(
        &mut self,
        serial: &[u8],
        appletid: i64,
        groupname: String,
    ) -> bool {
        // The group name arrives from a request parameter and is later rendered back into
        // pages and compared against the groups an applet defines, so it has to be an
        // identifier rather than arbitrary text. Accepting anything here would let a stored
        // group name carry markup into every page that lists memberships, and would create
        // groups that no applet ever declared.
        if !is_group_name(&groupname) {
            service::log::error!("Refusing to add a user to an invalid group name");
            return false;
        }
        // See the note on removing a user: the membership of a revoked user still has to be
        // manageable, so only the id is looked up here.
        let Some(userid) = self.get_id_from_serial(serial.to_vec()).await else {
            return false;
        };
        // A membership row that cannot be written is reported to the caller instead of
        // taking the request down.
        self.medium
            .execute(
                "INSERT INTO group_membership (userid, appletid, groupname) VALUES (?, ?, ?)",
                &[
                    DbValue::int(userid),
                    DbValue::int(appletid),
                    DbValue::Text(groupname),
                ],
            )
            .await
            .is_ok()
    }

    /// Retrieves a certificate id and certificate, if it is valid, or a reason for it to be invalid
    /// # Arguments
    /// * serial - The serial number of the certificate
    pub async fn get_cert_id_with_serial(
        &self,
        serial: &[u8],
    ) -> Result<MaybeError<(i64, x509_cert::Certificate), ocsp::response::RevokedInfo>, DbError>
    {
        let s_str = crate::utility::encode_hex(serial);
        service::log::info!("Looking for serial number {}", s_str);
        if matches!(self.medium, CaCertificateStorage::Nowhere) {
            return Ok(MaybeError::None);
        }
        let serial = serial.to_vec();
        let cert_id: Result<(i64, Vec<u8>), DbError> = async {
            let row = self
                .medium
                .query_one(
                    "SELECT certs.id, certs.der FROM certs INNER JOIN serials \
                     ON certs.id = serials.id WHERE serials.serial=?",
                    &[DbValue::Blob(serial.clone())],
                )
                .await?;
            Ok((row.get(0)?, row.get(1)?))
        }
        .await;

        let revoke_query = self.medium.revocation_for_serial(&serial).await?;

        match cert_id {
            Ok(c) => match revoke_query {
                Some(revoked) => Ok(MaybeError::Err(revoked.data)),
                None => {
                    use der::Decode;
                    let cert = x509_cert::Certificate::from_der(&c.1);
                    match cert {
                        Ok(cert) => {
                            service::log::info!("Found the cert");
                            Ok(MaybeError::Ok((c.0, cert)))
                        }
                        Err(_e) => Ok(MaybeError::None),
                    }
                }
            },
            Err(e) => {
                service::log::error!("Did not find the cert {:?}", e);
                Ok(MaybeError::None)
            }
        }
    }

    /// Initialize a Ca instance with the specified configuration.
    /// superior is used to generate the root certificate for intermediate authorities.
    pub async fn init(
        hsm: Arc<crate::hsm2::SecurityModule>,
        settings: &crate::ca::CaConfiguration,
        superior: Option<&mut LocalOrRemoteCa>,
        admin_csr: Option<&String>,
    ) -> Result<Self, CaLoadError> {
        service::log::info!("Attempting init for {}", settings.common_name);
        // Unable to to gnerate an intermediate instance without the superior ca reference
        if settings.inferior_to.is_some() && superior.is_none() {
            return Err(CaLoadError::SuperiorCaMissing);
        }

        let mut ca = Self::init_from_config(settings).await?;
        match settings.sign_method {
            CertificateSigningMethod::Https(m) => {
                {
                    service::log::info!("Generating a root certificate for ca operations");

                    let key_pair = hsm
                        .generate_https_keypair(&format!("{}-root", settings.common_name), m, 4096)
                        .unwrap();

                    let san: Vec<String> = settings.san.to_owned();
                    let mut certparams = rcgen::CertificateParams::new(san).unwrap();
                    certparams.distinguished_name = rcgen::DistinguishedName::new();

                    let cn = &settings.common_name;
                    let days = settings.days;
                    let chain_length = settings.chain_length;

                    certparams
                        .distinguished_name
                        .push(rcgen::DnType::CommonName, cn);
                    certparams.not_before = time::OffsetDateTime::now_utc();
                    certparams.not_after =
                        certparams.not_before + time::Duration::days(days as i64);
                    let basic_constraints = rcgen::BasicConstraints::Constrained(chain_length);
                    certparams.is_ca = rcgen::IsCa::Ca(basic_constraints);
                    let rootcert = if settings.inferior_to.is_none() {
                        let cert = certparams.self_signed(&key_pair).unwrap();
                        let cert_der = cert.der().to_owned();
                        CaCertificate::from_existing_https(
                            m,
                            ca.medium.clone(),
                            &cert_der,
                            Keypair::Hsm(key_pair),
                            "root".to_string(),
                            0,
                        )
                    } else if let Some(superior) = superior {
                        let id = superior.get_new_request_id().await.unwrap();
                        let key_usage_oids = vec![OID_EXTENDED_KEY_USAGE_SERVER_AUTH.to_owned()];
                        let extensions = vec![cert_common::CsrAttribute::build_extended_key_usage(
                            key_usage_oids,
                        )
                        .to_custom_extension()
                        .unwrap()];
                        let root_options = SigningRequestParams {
                            hsm: Some(hsm.clone()),
                            t: m,
                            name: format!("{}-root", ca.config.common_name),
                            common_name: ca.config.common_name.clone(),
                            names: ca.config.san.clone(),
                            extensions,
                            id,
                            days_valid: ca.config.days,
                        };
                        let root_csr = root_options.generate_request();
                        let (snb, _sn) = CaCertificateToBeSigned::calc_sn();
                        let mut root_cert = superior
                            .root_cert()
                            .unwrap()
                            .sign_csr(
                                root_csr,
                                &ca,
                                snb.to_vec(),
                                time::Duration::days(ca.config.days as i64),
                            )
                            .unwrap();
                        if let LocalOrRemoteCa::Local(superior) = superior {
                            superior
                                .save_user_cert(
                                    id,
                                    &root_cert.contents().map_err(|_| {
                                        CaLoadError::FailedToSaveCertificate("root".to_string())
                                    })?,
                                    Some(&snb),
                                )
                                .await;
                        }
                        root_cert.medium = ca.medium.clone();
                        root_cert
                    } else {
                        todo!("Intermediate certificate authority generation not possible");
                    };

                    rootcert
                        .save_to_medium(&mut ca, "")
                        .await
                        .map_err(|e| CaLoadError::FailedToSaveToMedium(e))?;
                    ca.root_cert = Ok(rootcert);
                }
                service::log::info!("Generating OCSP responder certificate");
                let key_usage_oids = vec![OID_EXTENDED_KEY_USAGE_OCSP_SIGNING.to_owned()];
                let extensions =
                    vec![
                        cert_common::CsrAttribute::build_extended_key_usage(key_usage_oids)
                            .to_custom_extension()
                            .unwrap(),
                    ];

                let id = ca.get_new_request_id().await.unwrap();
                let ocsp_options = SigningRequestParams {
                    hsm: Some(hsm.clone()),
                    t: m,
                    name: format!("{}-ocsp", ca.config.common_name),
                    common_name: "OCSP Responder".to_string(),
                    names: ca.ocsp_urls.to_owned(),
                    extensions,
                    id,
                    days_valid: ca.config.days,
                };
                let ocsp_csr = ocsp_options.generate_request();
                let mut ocsp_cert = ca
                    .root_cert
                    .as_ref()
                    .unwrap()
                    .sign_csr(
                        ocsp_csr,
                        &ca,
                        CaCertificateToBeSigned::calc_sn().0.to_vec(),
                        time::Duration::days(ca.config.days as i64),
                    )
                    .unwrap();
                ocsp_cert.medium = ca.medium.clone();
                ocsp_cert
                    .save_to_medium(&mut ca, "")
                    .await
                    .map_err(|e| CaLoadError::FailedToSaveToMedium(e))?;
                ca.ocsp_signer = Ok(ocsp_cert);

                let key_usage_oids = vec![OID_EXTENDED_KEY_USAGE_CLIENT_AUTH.to_owned()];
                let extensions =
                    vec![
                        cert_common::CsrAttribute::build_extended_key_usage(key_usage_oids)
                            .to_custom_extension()
                            .unwrap(),
                    ];
                service::log::info!("Generating administrator certificate");
                let id = ca.get_new_request_id().await.unwrap();
                let mut options = SigningRequestParams {
                    hsm: None,
                    t: m,
                    name: format!("{}-admin", ca.config.common_name),
                    common_name: format!("{} Administrator", settings.common_name),
                    names: Vec::new(),
                    extensions,
                    id,
                    days_valid: ca.config.days,
                };
                let admin_cert = match ca.config.admin_cert.clone() {
                    CertificateType::External => {
                        let Some(csr) = admin_csr else {
                            return Err(CaLoadError::AdminCreationExternalFailed(
                                "No csr present".to_string(),
                            ));
                        };
                        let (_, csr2) = der::Document::from_pem(csr).map_err(|e| {
                            CaLoadError::AdminCreationExternalFailed(format!(
                                "Invalid csr document 2 {} - {}",
                                e, csr
                            ))
                        })?;
                        use der::Encode;
                        let der = csr2.to_der().unwrap();
                        let csr_der = rustls_pki_types::CertificateSigningRequestDer::from(der);
                        let admin_csr = rcgen::CertificateSigningRequestParams::from_der(&csr_der)
                            .map_err(|e| {
                                CaLoadError::AdminCreationExternalFailed(format!(
                                    "Cannot parse csr {}",
                                    e
                                ))
                            })?;
                        let serial = CaCertificateToBeSigned::calc_sn().0.to_vec();
                        let cert_to_sign = CaCertificateToBeSigned {
                            algorithm: m,
                            medium: ca.medium.clone(),
                            csr: admin_csr,
                            keypair: None,
                            name: "".into(),
                            serial,
                        };
                        let mut admin_cert = ca
                            .root_cert
                            .as_ref()
                            .unwrap()
                            .sign_csr(
                                cert_to_sign,
                                &ca,
                                CaCertificateToBeSigned::calc_sn().0.to_vec(),
                                time::Duration::days(ca.config.days as i64),
                            )
                            .unwrap();
                        admin_cert.medium = ca.medium.clone();
                        admin_cert.name = format!("{}-admin", ca.config.common_name);
                        let p = "whatever"; // it won't matter because there is only public data in the certificate
                        admin_cert
                            .save_to_medium(&mut ca, p)
                            .await
                            .map_err(|e| CaLoadError::FailedToSaveToMedium(e))?;
                        admin_cert
                    }
                    CertificateType::Soft(p) => {
                        let admin_csr = options.generate_request();
                        let mut admin_cert = ca
                            .root_cert
                            .as_ref()
                            .unwrap()
                            .sign_csr(
                                admin_csr,
                                &ca,
                                CaCertificateToBeSigned::calc_sn().0.to_vec(),
                                time::Duration::days(ca.config.days as i64),
                            )
                            .unwrap();
                        admin_cert.medium = ca.medium.clone();
                        service::log::debug!("Saving admin cert to medium");
                        admin_cert
                            .save_to_medium(&mut ca, &p)
                            .await
                            .map_err(|e| CaLoadError::FailedToSaveToMedium(e))?;
                        admin_cert
                    }
                };
                ca.admin = Ok(admin_cert);
            }
            CertificateSigningMethod::Ssh(m) => {
                if settings.inferior_to.is_none() {
                    let key = m.generate_keypair(4096).unwrap();

                    let valid_after = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap()
                        .as_secs();
                    let valid_before = valid_after + (ca.config.days as u64 * 86400); // e.g. 1 year

                    let mut cert_builder = ssh_key::certificate::Builder::new_with_random_nonce(
                        &mut rand::thread_rng(),
                        key.public_key(),
                        valid_after,
                        valid_before,
                    )
                    .unwrap();
                    cert_builder.serial(0).unwrap();
                    cert_builder.key_id("root").unwrap();
                    cert_builder
                        .cert_type(ssh_key::certificate::CertType::User)
                        .unwrap();
                    cert_builder.valid_principal("invalid").unwrap();
                    cert_builder.comment(ca.config.common_name.clone()).unwrap();
                    let cert = cert_builder.sign(&key).unwrap();
                    let sshc = SshCertificate::new(m, Some(key.key_data().to_owned()), cert);
                    let root = CaCertificate::from_existing_ssh(
                        ca.medium.clone(),
                        sshc,
                        "root".to_string(),
                        CaCertificateToBeSigned::calc_sn().0.to_vec(),
                    );
                    root.save_to_medium(&mut ca, "")
                        .await
                        .map_err(CaLoadError::FailedToSaveToMedium)?;
                    ca.root_cert = Ok(root);
                } else if let Some(_superior) = superior {
                    todo!("Intermediate certificate authority generation not implemented");
                } else {
                    todo!("Intermediate certificate authority generation not possible");
                }
            }
        }
        Ok(ca)
    }

    /// Return a reference to the ocsp cert
    pub fn ocsp_ca_cert(&self) -> Result<&CaCertificate, &CertificateLoadingError> {
        self.ocsp_signer.as_ref()
    }

    /// Return a reference to the root cert
    pub fn root_ca_cert(&self) -> Result<&CaCertificate, &CertificateLoadingError> {
        self.root_cert.as_ref()
    }

    /// Get a list of groups for a specific applet id and user id
    pub async fn get_groups_for_applet_and_user(
        &self,
        applet_id: i64,
        user_id: i64,
    ) -> Vec<String> {
        let groups = self
            .medium
            .query(
                "SELECT groupname FROM group_membership WHERE userid=? AND appletid=?",
                &[DbValue::int(user_id), DbValue::int(applet_id)],
            )
            .await
            .unwrap_or_default();
        groups
            .iter()
            .map(|row| {
                let dbentry = DbEntry::new(row);
                dbentry.try_into().unwrap()
            })
            .collect()
    }

    /// Determines if the certificate id is admin for the specified applet
    pub async fn is_admin_for_applet(&self, applet_id: i64, userid: i64) -> bool {
        if let MaybeError::Ok(user_cert) = self.get_cert_with_id(userid).await {
            if self.is_admin(&user_cert).await {
                return true;
            }
        }
        if let Some(applet) = self.medium.retrieve_applet(applet_id).await {
            let agroups = applet.admin_groups();
            let ugroups = self.get_groups_for_applet_and_user(applet_id, userid).await;
            let mut found_match = false;
            for u in ugroups {
                for a in &agroups {
                    if *a == u {
                        found_match = true;
                        break;
                    }
                }
            }
            return found_match;
        }
        false
    }

    /// Returns true if the provided certificate is an admin certificate
    ///
    /// The comparison is made on the whole certificate, not on its serial number, subject
    /// and issuer. Those three fields are public and are copied by anyone who bothers to
    /// build a certificate, so matching on them would authenticate an attacker who has
    /// never seen the admin private key. Requiring the entire certificate to match means
    /// the presented credential has to be the real one.
    pub async fn is_admin(&self, cert: &x509_cert::Certificate) -> bool {
        let mut any_admin = false;
        if let Some(admin) = &self.super_admin {
            any_admin = true;
            let admin_x509_cert = admin.x509_cert();
            if let Ok(admin_x509_cert) = admin_x509_cert {
                if same_certificate(cert, &admin_x509_cert) {
                    return true;
                }
            }
        }
        if let Ok(admin) = &self.admin {
            any_admin = true;
            let admin_x509_cert = admin.x509_cert();
            if let Ok(admin_x509_cert) = admin_x509_cert {
                if same_certificate(cert, &admin_x509_cert) {
                    return true;
                }
            }
        }
        if !any_admin {
            service::log::error!("No admin certificate for admin operations available");
        }
        false
    }

    /// Performs an iteration of all certificates, processing them with the given closure. It returns the number of certificates total
    pub async fn certificate_processing<'a, F>(
        &'a self,
        num_results: i64,
        offset: i64,
        mut process: F,
    ) -> i64
    where
        F: FnMut(CertificateInfo) + Send + 'a,
    {
        let (s, mut r) = tokio::sync::mpsc::unbounded_channel();

        let self2_medium = self.medium.to_owned();
        let a = tokio::spawn(async move {
            use der::Decode;
            if matches!(self2_medium, CaCertificateStorage::Nowhere) {
                return 0;
            }
            let counti: i64 = self2_medium
                .query_scalar("SELECT COUNT(*) from certs", &[])
                .await
                .unwrap();
            let rows = self2_medium
                .query(
                    &format!("SELECT certs.*, revoked.*, serials.serial from certs LEFT JOIN revoked ON certs.id = revoked.id LEFT JOIN serials ON certs.id=serials.id LIMIT {} OFFSET {}", num_results, offset),
                    &[],
                )
                .await
                .unwrap();
            let mut index = 0;
            for row in rows {
                if let (Some(id), Some(der), date, reason, Some(serial)) = (
                    row.get::<i64>(0).ok(),
                    row.get::<Vec<u8>>(1).ok(),
                    row.get::<Option<String>>(3).ok().flatten(),
                    row.get::<Option<u32>>(4).ok().flatten(),
                    row.get::<Vec<u8>>(5).ok(),
                ) {
                    let revoked = if let Some(date) = date {
                        if let Some(reason) = reason {
                            match reason {
                                0 => Some(ocsp::response::CrlReason::OcspRevokeUnspecified),
                                1 => Some(ocsp::response::CrlReason::OcspRevokeKeyCompromise),
                                2 => Some(ocsp::response::CrlReason::OcspRevokeCaCompromise),
                                3 => Some(ocsp::response::CrlReason::OcspRevokeAffChanged),
                                4 => Some(ocsp::response::CrlReason::OcspRevokeSuperseded),
                                5 => Some(ocsp::response::CrlReason::OcspRevokeCessOperation),
                                6 => Some(ocsp::response::CrlReason::OcspRevokeCertHold),
                                8 => Some(ocsp::response::CrlReason::OcspRevokeRemoveFromCrl),
                                9 => Some(ocsp::response::CrlReason::OcspRevokePrivWithdrawn),
                                10 => Some(ocsp::response::CrlReason::OcspRevokeAaCompromise),
                                _ => None,
                            }
                        } else {
                            None
                        }
                    } else {
                        None
                    };
                    let cert: x509_cert::Certificate =
                        x509_cert::Certificate::from_der(&der).unwrap();
                    let ci = CertificateInfo {
                        id,
                        cert,
                        serial,
                        revoked,
                    };
                    s.send(ci).unwrap();
                    index += 1;
                }
            }
            counti
        });
        while let Some(c) = r.recv().await {
            process(c);
        }
        a.await.unwrap()
    }

    /// Performs an iteration of all csr that are not done, processing them with the given closure.
    pub async fn csr_processing<'a, F>(&'a self, mut process: F)
    where
        F: FnMut(usize, CsrRequest, Vec<u8>) + Send + 'a,
    {
        let (s, mut r) = tokio::sync::mpsc::unbounded_channel();

        let self2_medium = self.medium.to_owned();
        tokio::spawn(async move {
            if matches!(self2_medium, CaCertificateStorage::Nowhere) {
                return;
            }
            let rows = self2_medium
                .query(
                    "SELECT * from csr INNER JOIN serials ON csr.id = serials.id WHERE done='0'",
                    &[],
                )
                .await
                .unwrap();
            let mut index = 0;
            for row in rows {
                let serial = row.get(8).unwrap();
                let csr: CsrRequest = DbEntry::new(&row).into();
                s.send((index, csr, serial)).unwrap();
                index += 1;
            }
        });
        while let Some((index, csr, serial)) = r.recv().await {
            process(index, csr, serial);
        }
    }

    /// Performs an iteration of all ssh request that are not done, processing them with the given closure.
    pub async fn ssh_processing<'a, F>(&'a self, mut process: F)
    where
        F: FnMut(usize, SshRequest, i64) + Send + 'a,
    {
        let (s, mut r) = tokio::sync::mpsc::unbounded_channel();

        let self2_medium = self.medium.to_owned();
        tokio::spawn(async move {
            if matches!(self2_medium, CaCertificateStorage::Nowhere) {
                return;
            }
            let rows = self2_medium
                .query("SELECT sshr.*, serials.serial from sshr LEFT JOIN serials on sshr.id=serials.id WHERE sshr.done='0'", &[])
                .await
                .unwrap();
            let mut index = 0;
            for row in rows {
                let id = row.get(0).unwrap();
                let csr = DbEntry::new(&row).into();
                s.send((index, csr, id)).unwrap();
                index += 1;
            }
        });
        while let Some((index, csr, id)) = r.recv().await {
            process(index, csr, id);
        }
    }

    /// Retrieve the specified serial number of user certificate
    pub async fn get_user_cert(&self, serial: Vec<u8>) -> Option<RawCertificateInfo> {
        if matches!(self.medium, CaCertificateStorage::Nowhere) {
            return None;
        }
        let cert: Result<RawCertificateInfo, DbError> = async {
            let row = self
                .medium
                .query_one(
                    "SELECT der, reason, date FROM certs LEFT JOIN revoked on certs.id=revoked.id LEFT JOIN serials on certs.id=serials.id WHERE serials.serial=?",
                    &[DbValue::Blob(serial.clone())],
                )
                .await?;
            let cert = row.get(0)?;
            let reason: Option<u32> = row.get::<Option<u32>>(1).ok().flatten();
            let reason = reason.map(|r| match_crl_reason(r as i32)).flatten();
            let ts: Option<String> = row.get::<Option<String>>(2).ok().flatten();
            let t = if let Some(ts) = &ts {
                let tsa: Vec<u32> = ts.split(';').map(|a| a.parse::<u32>().unwrap()).collect();
                ocsp::common::asn1::GeneralizedTime::new(
                    tsa[0] as i32,
                    tsa[1],
                    tsa[2],
                    tsa[3],
                    tsa[4],
                    tsa[5],
                )
                .ok()
            } else {
                None
            };
            let data = if let Some(t) = t {
                let tsa: Vec<u32> = ts
                    .clone()
                    .unwrap()
                    .split(';')
                    .map(|a| a.parse::<u32>().unwrap())
                    .collect();
                let tstring = format!(
                    "{:04};{:02};{:02};{:02};{:02};{:02}",
                    tsa[0], tsa[1], tsa[2], tsa[3], tsa[4], tsa[5]
                );
                service::log::info!("Parsing revoke string {:?}", tstring);
                let datetime =
                    chrono::NaiveDateTime::parse_from_str(&tstring, "%Y;%m;%d;%H;%M;%S")
                        .unwrap()
                        .and_utc();
                let a = RevokedInfo::new(t, reason);
                Some(RevokeData {
                    data: a,
                    revoked: datetime,
                })
            } else {
                None
            };
            Ok(RawCertificateInfo {
                cert,
                serial,
                revoked: data,
            })
        }
        .await;
        cert.inspect_err(|a| service::log::info!("USER CERT ERR IS {:?}", a))
            .ok()
    }

    /// Retrieve the reason the csr was rejected
    pub async fn get_rejection_reason_by_serial(&self, serial: Vec<u8>) -> Option<String> {
        if matches!(self.medium, CaCertificateStorage::Nowhere) {
            return None;
        }
        match &self.config.sign_method {
            cert_common::CertificateSigningMethod::Https(_) => {
                let row = self
                    .medium
                    .query_one(
                        "SELECT csr.*, serials.serial FROM csr LEFT JOIN serials ON csr.id=serials.id WHERE serials.serial=?",
                        &[DbValue::Blob(serial)],
                    )
                    .await
                    .ok()?;
                let rejection = CsrRejection::try_from(DbEntry::new(&row)).ok()?;
                Some(rejection.rejection)
            }
            cert_common::CertificateSigningMethod::Ssh(_) => {
                // Only a request that actually carries a rejection counts as rejected,
                // pending requests keep a null rejection column.
                self.medium
                    .query_scalar::<Option<String>>(
                        "SELECT sshr.rejection FROM sshr LEFT JOIN serials ON sshr.id=serials.id \
                         WHERE serials.serial=? AND sshr.rejection IS NOT NULL",
                        &[DbValue::Blob(serial)],
                    )
                    .await
                    .ok()
                    .flatten()
            }
        }
    }

    /// Reject an existing certificate signing request by id.
    pub async fn reject_csr_by_serial(
        &mut self,
        serial: Vec<u8>,
        reason: &String,
    ) -> Result<(), CertificateSigningError> {
        let csr = self.get_csr_by_serial(serial).await;
        if csr.is_none() {
            return Err(CertificateSigningError::CsrDoesNotExist);
        }
        let csr = csr.unwrap();
        let reject = CsrRejection::from_csr_with_reason(csr, reason);
        self.store_rejection(&reject).await?;
        Ok(())
    }

    /// Reject an existing ssh certificate request by serial.
    ///
    /// Ssh requests are stored in their own table, so they are rejected separately from
    /// the x509 certificate signing requests.
    pub async fn reject_ssh_request_by_serial(
        &mut self,
        serial: Vec<u8>,
        reason: &String,
    ) -> Result<(), CertificateSigningError> {
        let request = self.get_ssh_request_by_serial(serial).await;
        if request.is_none() {
            return Err(CertificateSigningError::CsrDoesNotExist);
        }
        let reject = SshRejection::from_csr_with_reason(request.unwrap(), reason);
        self.store_ssh_rejection(&reject).await
    }

    /// Store a rejection of an ssh request
    async fn store_ssh_rejection(
        &mut self,
        reject: &SshRejection,
    ) -> Result<(), CertificateSigningError> {
        let id = reject.id;
        let rejection = reject.rejection.to_owned();
        let s = self
            .medium
            .execute(
                "UPDATE sshr SET rejection = ? WHERE id = ?",
                &[DbValue::Text(rejection), DbValue::int(id)],
            )
            .await;
        self.mark_ssh_done(id)
            .await
            .map_err(|_| CertificateSigningError::FailedToDeleteRequest)?;
        match s {
            Err(_) => Err(CertificateSigningError::FailedToDeleteRequest),
            Ok(_) => Ok(()),
        }
    }

    /// Store a rejection struct
    async fn store_rejection(
        &mut self,
        reject: &CsrRejection,
    ) -> Result<(), CertificateSigningError> {
        let id = self
            .get_id_from_serial(reject.serial.clone())
            .await
            .unwrap();
        let rejection = reject.rejection.to_owned();
        // The column name is never quoted here, because quoting it the way sqlite allows is
        // not something every backend accepts.
        let s = self
            .medium
            .execute(
                "UPDATE csr SET rejection = ? WHERE id = ?",
                &[DbValue::Text(rejection), DbValue::int(id)],
            )
            .await;
        self.mark_csr_done(id)
            .await
            .map_err(|_| CertificateSigningError::FailedToDeleteRequest)?;
        match s {
            Err(_) => Err(CertificateSigningError::FailedToDeleteRequest),
            Ok(_) => Ok(()),
        }
    }

    /// Retrieve a https certificate signing request by id, if it exists
    pub async fn get_csr_by_serial(&self, sn: Vec<u8>) -> Option<CsrRequest> {
        let cert: Result<CsrRequest, DbError> = async {
            let row = self
                .medium
                .query_one(
                    "SELECT * FROM csr INNER JOIN serials ON csr.id = serials.id WHERE serials.serial=?",
                    &[DbValue::Blob(sn)],
                )
                .await?;
            Ok(DbEntry::new(&row).into())
        }
        .await;
        match cert {
            Ok(c) => Some(c),
            Err(e) => {
                service::log::error!("Error retrieving csr {:?}", e);
                None
            }
        }
    }

    /// Retrieve a ssh certificate signing request by id, if it exists
    pub async fn get_ssh_request_by_serial(&self, serial: Vec<u8>) -> Option<SshRequest> {
        let cert: Result<SshRequest, DbError> = async {
            let row = self
                .medium
                .query_one(
                    "SELECT sshr.*, serials.serial FROM sshr LEFT JOIN serials on sshr.id=serials.id WHERE serials.serial=?",
                    &[DbValue::Blob(serial)],
                )
                .await?;
            Ok(DbEntry::new(&row).into())
        }
        .await;
        match cert {
            Ok(c) => Some(c),
            Err(e) => {
                service::log::error!("Error retrieving sshr {:?}", e);
                None
            }
        }
    }

    /// Save an ssh request to the storage medium
    pub async fn save_ssh_request(&mut self, sshr: &SshRequest) -> Result<(), ()> {
        let csr = sshr.to_owned();
        let principals = csr.principals.join("/n");
        // The request row and its serial are one logical change; committed
        // separately, a failure between them leaves a request that can never be
        // found by serial (or a serial pointing at nothing).
        self.medium
            .transact(&[
                (
                    // `usage` is a word mysql reserves, so it has to be quoted to be a column
                    // name there.
                    "INSERT INTO sshr (id, requestor, email, phone, pubkey, principals, comment, `usage`) \
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
                    &[
                        DbValue::int(csr.id),
                        DbValue::Text(csr.name),
                        DbValue::Text(csr.email),
                        DbValue::Text(csr.phone),
                        DbValue::Text(csr.pubkey),
                        DbValue::Text(principals),
                        DbValue::Text(csr.comment),
                        DbValue::int(csr.usage),
                    ][..],
                ),
                (
                    "INSERT INTO serials (id, serial) VALUES (?, ?)",
                    &[DbValue::int(csr.id), DbValue::Blob(csr.sn)][..],
                ),
            ])
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// Save the csr to the storage medium
    pub async fn save_csr(&mut self, csr: &CsrRequest) -> Result<(), ()> {
        let CsrRequest {
            cert,
            name,
            email,
            phone,
            id,
            sn,
        } = csr.to_owned();
        // One logical change writes two rows; see `save_ssh_request`.
        self.medium
            .transact(&[
                (
                    "INSERT INTO csr (id, requestor, email, phone, pem) VALUES (?, ?, ?, ?, ?)",
                    &[
                        DbValue::int(id),
                        DbValue::Text(name),
                        DbValue::Text(email),
                        DbValue::Text(phone),
                        DbValue::Text(cert),
                    ][..],
                ),
                (
                    "INSERT INTO serials (id, serial) VALUES (?, ?)",
                    &[DbValue::int(id), DbValue::Blob(sn)][..],
                ),
            ])
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// Get the dates the ca is valid
    pub fn get_validity(&self) -> Option<x509_cert::time::Validity> {
        if let Ok(root) = &self.root_cert {
            match &root.data {
                CertificateData::Https(m) => m.x509_cert().map(|c| c.tbs_certificate.validity).ok(),
                CertificateData::Ssh(m) => {
                    let after = m.cert.valid_after_time();
                    let before = m.cert.valid_before_time();

                    Some(x509_cert::time::Validity {
                        not_before: x509_cert::time::Time::UtcTime(
                            UtcTime::from_system_time(after).ok()?,
                        ),
                        not_after: x509_cert::time::Time::UtcTime(
                            UtcTime::from_system_time(before).ok()?,
                        ),
                    })
                }
            }
        } else {
            None
        }
    }

    /// Append a durable structured record of a state changing action.
    ///
    /// Everything that changes the state of this authority writes through here so
    /// the audit trail has one writer: when, who (the subject of the caller's
    /// client certificate, or how else they proved out), from what address, which
    /// action, which serial, and the outcome. A record that cannot be written is
    /// reported loudly but never changes the caller's result: the action it
    /// describes has usually already taken effect, and failing the request at that
    /// point would only hide that from the operator.
    pub async fn audit_record(
        &self,
        s: &crate::utility::WebPageContext,
        actor: &str,
        action: &str,
        serial: Option<&str>,
        result: &str,
    ) {
        let date = chrono::Utc::now().to_rfc3339();
        let peer = match s.peer {
            Some(peer) => peer.to_string(),
            None => "unknown".to_string(),
        };
        let id = match self.medium.next_id().await {
            Some(id) => id,
            None => {
                service::log::error!(
                    "No id could be allocated for an audit record ({action} on {})",
                    self.config.get_pki_name()
                );
                return;
            }
        };
        if let Err(e) = self
            .medium
            .execute(
                "INSERT INTO audit (id, date, actor, peer, action, serial, result) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                &[
                    DbValue::int(id),
                    DbValue::Text(date),
                    DbValue::Text(actor.to_string()),
                    DbValue::Text(peer),
                    DbValue::Text(action.to_string()),
                    DbValue::opt_text(serial.map(|serial| serial.to_string())),
                    DbValue::Text(result.to_string()),
                ],
            )
            .await
        {
            service::log::error!(
                "Failed to write an audit record ({action} on {}): {e}",
                self.config.get_pki_name()
            );
        }
    }

    /// Ask the storage backend whether it answers a trivial query.
    ///
    /// For the health endpoint. A ca stored nowhere has no backend to reach, and
    /// that is the test mode rather than an outage.
    pub async fn storage_healthy(&self) -> Result<(), String> {
        if matches!(self.medium, CaCertificateStorage::Nowhere) {
            return Ok(());
        }
        self.medium
            .query_scalar::<i64>("SELECT 1", &[])
            .await
            .map(|_| ())
            .map_err(|_| {
                format!(
                    "the storage for {} did not answer",
                    self.config.get_pki_name()
                )
            })
    }

    /// Mark an https request as signed and store the certificate it produced as a
    /// single transaction.
    ///
    /// The request row, the certificate row and the search index have to all move
    /// or none of them does. Committed separately, a failure between them leaves a
    /// request marked done with no certificate behind, which the pending list then
    /// hides from an operator who would otherwise retry it.
    pub async fn issue_certificate(&mut self, id: i64, der: &[u8]) -> Result<(), ()> {
        let mut statements: Vec<(String, Vec<DbValue>)> = vec![
            (
                "UPDATE csr SET done=1 WHERE id=?".to_string(),
                vec![DbValue::int(id)],
            ),
            (
                "INSERT INTO certs (id, der) VALUES (?, ?)".to_string(),
                vec![DbValue::int(id), DbValue::Blob(der.to_vec())],
            ),
        ];
        if let Ok(cert) = x509_cert::Certificate::from_der(der) {
            if let Ok(searchable) = CertificateSearchable::try_from(&cert) {
                // Destructured to make it obvious that items were missed if they are
                // added in the future, exactly as in `insert_searchable`.
                let CertificateSearchable {
                    common_name,
                    country,
                    state,
                    locality,
                    organization,
                    ou,
                } = searchable;
                let sql = self.medium.upsert_statement(
                    "searchable",
                    &[
                        "id",
                        "cn",
                        "country",
                        "state",
                        "locality",
                        "organization",
                        "ou",
                    ],
                );
                statements.push((
                    sql,
                    vec![
                        DbValue::int(id),
                        DbValue::opt_text(common_name),
                        DbValue::opt_text(country),
                        DbValue::opt_text(state),
                        DbValue::opt_text(locality),
                        DbValue::opt_text(organization),
                        DbValue::opt_text(ou),
                    ],
                ));
            }
        }
        let borrowed: Vec<(&str, &[DbValue])> = statements
            .iter()
            .map(|(sql, params)| (sql.as_str(), &params[..]))
            .collect();
        self.medium.transact(&borrowed).await.map_err(|_| ())
    }

    /// Mark an ssh request as signed and store the certificate as a single
    /// transaction.
    ///
    /// Ssh certificates are stored in openssh format rather than der, so they add
    /// nothing to the searchable index; the request and certificate rows still have
    /// to move together.
    pub async fn issue_ssh_certificate(&mut self, id: i64, contents: &[u8]) -> Result<(), ()> {
        let statements: Vec<(String, Vec<DbValue>)> = vec![
            (
                "UPDATE sshr SET done=1 WHERE id=?".to_string(),
                vec![DbValue::int(id)],
            ),
            (
                "INSERT INTO certs (id, der) VALUES (?, ?)".to_string(),
                vec![DbValue::int(id), DbValue::Blob(contents.to_vec())],
            ),
        ];
        let borrowed: Vec<(&str, &[DbValue])> = statements
            .iter()
            .map(|(sql, params)| (sql.as_str(), &params[..]))
            .collect();
        self.medium.transact(&borrowed).await.map_err(|_| ())
    }

    /// Marks the specified csr as done
    pub async fn mark_csr_done(&mut self, id: i64) -> Result<(), ()> {
        self.medium
            .execute("UPDATE csr SET done=1 WHERE id=?", &[DbValue::int(id)])
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// Mark an ssh request as having been processed
    pub async fn mark_ssh_done(&mut self, id: i64) -> Result<(), ()> {
        self.medium
            .execute("UPDATE sshr SET done=1 WHERE id=?", &[DbValue::int(id)])
            .await
            .map_err(|_| ())?;
        Ok(())
    }

    /// Looks up the certificate id from the serial number
    pub async fn get_id_from_serial(&mut self, serial: Vec<u8>) -> Option<i64> {
        self.medium
            .query_scalar::<i64>(
                "SELECT id from serials where serial=?",
                &[DbValue::Blob(serial)],
            )
            .await
            .ok()
    }

    pub async fn insert_searchable(&mut self, cert: &x509_cert::Certificate, id: i64) {
        let searchable = CertificateSearchable::try_from(cert);
        if let Ok(s) = searchable {
            // destructure to make it obvious that items were missed if they are added in the future
            let CertificateSearchable {
                common_name,
                country,
                state,
                locality,
                organization,
                ou,
            } = s;
            let query = self.medium.upsert_statement(
                "searchable",
                &[
                    "id",
                    "cn",
                    "country",
                    "state",
                    "locality",
                    "organization",
                    "ou",
                ],
            );
            self.medium
                .execute(
                    &query,
                    &[
                        DbValue::int(id),
                        DbValue::opt_text(common_name),
                        DbValue::opt_text(country),
                        DbValue::opt_text(state),
                        DbValue::opt_text(locality),
                        DbValue::opt_text(organization),
                        DbValue::opt_text(ou),
                    ],
                )
                .await
                .expect("Failed to insert");
        }
    }

    /// Save the user cert of the specified index to storage
    pub async fn save_user_cert(&mut self, id: i64, der: &[u8], sn: Option<&[u8]>) {
        let decoded_cert = x509_cert::Certificate::from_der(der);
        self.medium
            .execute(
                "INSERT INTO certs (id, der) VALUES (?, ?)",
                &[DbValue::int(id), DbValue::Blob(der.to_vec())],
            )
            .await
            .expect("Failed to insert certificate");
        if let Some(sn) = sn {
            self.medium
                .execute(
                    "INSERT INTO serials (id, serial) VALUES (?, ?)",
                    &[DbValue::int(id), DbValue::Blob(sn.to_vec())],
                )
                .await
                .expect("Failed to insert serial number for certificate");
        }
        if let Ok(cert) = decoded_cert {
            self.insert_searchable(&cert, id).await;
        }
    }

    /// Returns the ocsp url, based on the application settings, preferring https over http
    pub fn get_ocsp_urls(settings: &crate::ca::CaConfiguration) -> Result<Vec<String>, ()> {
        let mut urls = Vec::new();

        for san in &settings.san {
            let san: &str = san.as_str();

            let mut url = String::new();
            let mut port_override = None;
            if let Some(p) = settings.https_port {
                let default_port = 443;
                if p != default_port {
                    port_override = Some(p);
                }
                url.push_str("https://");
            } else if let Some(p) = settings.http_port {
                let default_port = 80;
                if p != default_port {
                    port_override = Some(p);
                }
                url.push_str("http://");
            } else {
                url.push_str("https://");
            }

            url.push_str(san);
            if let Some(p) = port_override {
                url.push_str(&format!(":{}", p));
            }

            let proxy = if let Some(p) = &settings.proxy { p } else { "" };

            let pki = settings.get_pki_name();
            url.push('/');
            url.push_str(proxy);
            url.push_str(pki);
            url.push_str("ca/ocsp");
            urls.push(url);
        }

        Ok(urls)
    }

    /// Attempt to load a certificate by id
    async fn load_user_cert(&self, id: i64) -> Result<CaCertificate, CertificateLoadingError> {
        let cert: Result<Vec<u8>, DbError> = self
            .medium
            .query_scalar("SELECT der FROM certs WHERE id=?", &[DbValue::int(id)])
            .await;
        match cert {
            Ok(c) => {
                use der::Decode;
                let c = x509_cert::Certificate::from_der(&c)
                    .map_err(|_| CertificateLoadingError::InvalidCert(format!("ID: {}", id)))?;
                let serial = c.tbs_certificate.serial_number.as_bytes().to_vec();
                let cac = CaCertificate {
                    medium: self.medium.clone(),
                    data: CertificateData::from_x509(c)?,
                    name: "".to_string(), //TODO fill this in with data from the certificate subject name
                    serial,
                };
                service::log::info!("Found the cert");
                Ok(cac)
            }
            Err(e) => {
                service::log::error!("Did not find the cert {:?}", e);
                Err(CertificateLoadingError::DoesNotExist(format!("ID: {}", id)))
            }
        }
    }

    /// Attempt to load a certificate by name, first from hsm, from external, then from p12
    async fn load_cert(
        &self,
        hsm: Arc<crate::hsm2::SecurityModule>,
        name: &str,
        password: Option<&str>,
    ) -> Result<CaCertificate, CertificateLoadingError> {
        let hsm_name = format!("{}-{}", self.config.common_name, name);
        if let Ok(cert) = self.medium.load_hsm_from_medium(hsm, &hsm_name).await {
            Ok(cert)
        } else if let Ok(rc) = self.medium.load_p12_from_medium(&hsm_name).await {
            if let Some(password) = password {
                Ok(cert_common::pkcs12::Pkcs12::load_from_data(
                    &rc.contents,
                    password.as_bytes(),
                    rc.id,
                )
                .try_into()
                .map_err(|_| CertificateLoadingError::InvalidCert(name.to_string()))?)
            } else {
                use der::Decode;
                let x509 = x509_cert::Certificate::from_der(&rc.contents)
                    .map_err(|_| CertificateLoadingError::InvalidCert(name.to_string()))?;
                let serial = x509.tbs_certificate.serial_number.as_bytes().to_vec();
                let cert = CaCertificate {
                    medium: self.medium.clone(),
                    data: CertificateData::from_x509(x509)
                        .map_err(|_| CertificateLoadingError::InvalidCert(name.to_string()))?,
                    name: hsm_name.clone(),
                    serial,
                };
                Ok(cert)
            }
        } else {
            service::log::debug!("{} does not exist 2", name);
            Err(CertificateLoadingError::DoesNotExist(name.to_string()))
        }
    }

    /// Load ca stuff
    pub async fn load(
        hsm: Arc<crate::hsm2::SecurityModule>,
        settings: &crate::ca::CaConfiguration,
    ) -> Result<Self, CaLoadError> {
        service::log::debug!("Trying to load ca from config");
        let mut ca = Self::from_config(settings).await?;
        service::log::debug!("Done loading ca from config");
        // These will error when the ca needs to be built
        match &ca.config.sign_method {
            CertificateSigningMethod::Https(_m) => {
                service::log::debug!("Trying to load ocsp cert");
                ca.load_ocsp_cert(hsm.clone()).await?;
                match &settings.admin_cert {
                    CertificateType::External => {
                        service::log::debug!("Trying to load admin cert");
                        ca.load_admin_cert(hsm.clone(), "whatever")
                            .await
                            .map_err(|e| {
                                service::log::debug!(
                                    "There was a problem loading the admin certificate {:?}",
                                    e
                                );
                                CaLoadError::CertificateLoadingError(e.to_owned())
                            })?;
                        service::log::debug!("Success load admin cert");
                    }
                    CertificateType::Soft(p) => {
                        service::log::debug!("Trying to load admin cert");
                        ca.load_admin_cert(hsm.clone(), p).await.map_err(|e| {
                            service::log::debug!(
                                "There was a problem loading the admin certificate {:?}",
                                e
                            );
                            CaLoadError::CertificateLoadingError(e.to_owned())
                        })?;
                        service::log::debug!("Success load admin cert");
                    }
                }
                service::log::debug!("Trying to load root cert");
                ca.load_root_ca_cert(hsm).await.map_err(|e| {
                    service::log::debug!(
                        "There was a problem loading the root certificate {:?}",
                        e
                    );
                    CaLoadError::CertificateLoadingError(e.to_owned())
                })?;
            }
            CertificateSigningMethod::Ssh(_m) => {
                ca.load_root_ca_cert(hsm)
                    .await
                    .map_err(|e| CaLoadError::CertificateLoadingError(e.to_owned()))?;
            }
        }
        Ok(ca)
    }

    /// Load the root ca cert from the specified storage media, converting to der as required.
    pub async fn load_root_ca_cert(
        &mut self,
        hsm: Arc<crate::hsm2::SecurityModule>,
    ) -> Result<&CaCertificate, &CertificateLoadingError> {
        if self.root_cert.is_err() {
            self.root_cert = self.load_cert(hsm, "root", None).await;
        }
        self.root_cert.as_ref()
    }

    /// Get the protected admin certificate, only useful for soft admin tokens
    pub async fn get_admin_cert(&self) -> Result<CaCertificate, CertificateLoadingError> {
        let cname = format!("{}-admin", self.config.common_name);
        match &self.config.admin_cert {
            CertificateType::Soft(p) => {
                if let Ok(rc) = self.medium.load_p12_from_medium(&cname).await {
                    Ok(cert_common::pkcs12::Pkcs12::load_from_data(
                        &rc.contents,
                        p.as_bytes(),
                        rc.id,
                    )
                    .try_into()
                    .map_err(|_| CertificateLoadingError::InvalidCert("admin".to_string()))?)
                } else {
                    service::log::debug!("Failed to load p12 from medium");
                    Err(CertificateLoadingError::DoesNotExist("admin".to_string()))
                }
            }
            CertificateType::External => self.admin.clone(),
        }
    }

    /// Returns the already loaded admin key
    pub fn examine_admin_cert(&self) -> Result<&CaCertificate, &CertificateLoadingError> {
        self.admin.as_ref()
    }

    /// Load the admin certificate as defined by a smartcard certificate
    pub async fn load_admin_smartcard(
        &mut self,
        hsm: Arc<crate::hsm2::SecurityModule>,
    ) -> Result<&CaCertificate, &CertificateLoadingError> {
        if self.admin.is_err() {
            self.admin = self.load_cert(hsm, "admin", None).await.map(|mut a| {
                a.erase_private_key();
                a
            });
        }
        self.admin.as_ref()
    }

    /// Load the admin signer certificate, loading if required and erasing the private key.
    pub async fn load_admin_cert(
        &mut self,
        hsm: Arc<crate::hsm2::SecurityModule>,
        password: &str,
    ) -> Result<&CaCertificate, &CertificateLoadingError> {
        if self.admin.is_err() {
            self.admin = self
                .load_cert(hsm, "admin", Some(password))
                .await
                .map(|mut a| {
                    a.erase_private_key();
                    a
                });
        }
        self.admin.as_ref()
    }

    /// Load the ocsp signer certificate, loading if required.
    pub async fn load_ocsp_cert(
        &mut self,
        hsm: Arc<crate::hsm2::SecurityModule>,
    ) -> Result<&CaCertificate, &CertificateLoadingError> {
        if self.ocsp_signer.is_err() {
            self.ocsp_signer = self.load_cert(hsm, "ocsp", None).await;
        }
        self.ocsp_signer.as_ref()
    }

    /// Insert a super admin certificate if one does not already exist.
    pub fn insert_super_admin(&mut self, admin: CaCertificate) {
        if self.super_admin.is_none() {
            self.super_admin.replace(admin);
        }
    }

    /// Add an admin certificate from a superior certificate authority. A superior authority is one that is directly or indirectly responsible for creating this authority.
    pub fn add_superior_admin(&mut self, admin: CaCertificate) {
        self.admin_authorities.push(admin);
    }

    /// Retrieve a copy of all superior admin certificates, used for building the proper chain of superior admin certificates.
    pub fn get_superior_admin(&self) -> Vec<CaCertificate> {
        self.admin_authorities.clone()
    }

    /// Create a Self from the application configuration
    pub async fn from_config(settings: &crate::ca::CaConfiguration) -> Result<Self, CaLoadError> {
        let mut medium = settings
            .path
            .build()
            .await
            .map_err(|e| CaLoadError::StorageError(e))?;
        medium
            .validate()
            .await
            .map_err(|_e| CaLoadError::FailedToValidateStorage)?;
        Ok(Self {
            public_names: settings.public_names.clone(),
            database: settings.database.clone(),
            http: settings.http.clone(),
            https: settings.https.clone(),
            general: settings
                .general
                .clone()
                .ok_or(CaLoadError::GeneralSettingsMissing)?,
            medium,
            root_cert: Err(CertificateLoadingError::DoesNotExist("root".to_string())),
            ocsp_signer: Err(CertificateLoadingError::DoesNotExist("ocsp".to_string())),
            admin: Err(CertificateLoadingError::DoesNotExist("admin".to_string())),
            ocsp_urls: Self::get_ocsp_urls(settings)
                .map_err(|_| CaLoadError::FailedToBuildOcspUrl)?,
            admin_access: Zeroizing::new(settings.admin_access_password.to_string()),
            config: settings.to_owned(),
            super_admin: None,
            admin_authorities: Vec::new(),
            shutdown: None,
            debug_level: settings.debug_level.clone(),
            security_configuration: settings.security_config.clone(),
            #[cfg(feature = "tpm2")]
            tpm2_required: settings.tpm2_required,
        })
    }

    /// Get a new request id, if possible
    pub async fn get_new_request_id(&self) -> Option<i64> {
        self.medium.next_id().await
    }

    /// Get the status of the status, part of handling an ocsp request
    /// # Arguments
    /// * root_cert - The root certificate of the ca authority
    /// * certid - The certid from an ocsp request to check
    pub async fn get_cert_status(
        &self,
        root_cert: &x509_cert::Certificate,
        certid: &ocsp::common::asn1::CertId,
    ) -> Result<ocsp::response::CertStatus, OcspStatusError> {
        let oid_der = certid
            .hash_algo
            .to_der_raw()
            .map_err(|_| OcspStatusError::Malformed)?;
        let oid: yasna::models::ObjectIdentifier =
            yasna::decode_der(&oid_der).map_err(|_| OcspStatusError::Malformed)?;

        let mut revoke_reason = None;
        let mut status = ocsp::response::CertStatusCode::Unknown;

        let hash = if oid == OID_HASH_SHA1.to_yasna() {
            service::log::info!("Using sha1 for hashing");
            HashType::Sha1
        } else if oid == OID_SHA256.to_yasna() {
            service::log::info!("Using sha256 for hashing");
            HashType::Sha256
        } else if oid == yasna::models::ObjectIdentifier::from_slice(&OID_SHA384) {
            service::log::info!("Using sha384 for hashing");
            HashType::Sha384
        } else {
            service::log::error!("Unknown OID for hash is {:?}", oid);
            HashType::Unknown
        };

        let dn = {
            use der::Encode;
            root_cert
                .tbs_certificate
                .subject
                .to_der()
                .map_err(|_| OcspStatusError::Malformed)?
        };
        let dnhash = hash.hash(&dn).ok_or(OcspStatusError::Malformed)?;

        if dnhash == certid.issuer_name_hash {
            let key2 = root_cert
                .tbs_certificate
                .subject_public_key_info
                .subject_public_key
                .raw_bytes();
            let keyhash = hash.hash(key2).ok_or(OcspStatusError::Malformed)?;
            if keyhash == certid.issuer_key_hash {
                // A failure of the lookup itself must not be answered as though the
                // certificate were good, so the error is propagated rather than swallowed.
                let cert = self
                    .get_cert_id_with_serial(&certid.serial_num)
                    .await
                    .map_err(|_| OcspStatusError::Internal)?;
                match cert {
                    MaybeError::Ok(_cert_id) => {
                        status = ocsp::response::CertStatusCode::Good;
                    }
                    MaybeError::Err(e) => {
                        status = ocsp::response::CertStatusCode::Revoked;
                        revoke_reason = Some(e);
                    }
                    MaybeError::None => {
                        status = ocsp::response::CertStatusCode::Revoked;
                        let reason = ocsp::response::CrlReason::OcspRevokeUnspecified;
                        revoke_reason = Some(ocsp::response::RevokedInfo::new(
                            ocsp::common::asn1::GeneralizedTime::now(),
                            Some(reason),
                        ))
                    }
                }
            }
        }

        Ok(ocsp::response::CertStatus::new(status, revoke_reason))
    }
}

/// True when `name` is shaped like a group identifier.
///
/// Group names are stored, listed on pages, and compared against the groups an applet
/// declares, so they are constrained to a plain identifier character set with a sane length.
fn is_group_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 64
        && name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '_' | '-' | '.'))
}

/// True when two certificates are the same certificate.
///
/// Both sides are re-encoded, so the comparison is made on the canonical form of each and
/// is unaffected by how the peer happened to serialize the one it sent.
fn same_certificate(a: &x509_cert::Certificate, b: &x509_cert::Certificate) -> bool {
    use der::Encode;
    match (a.to_der(), b.to_der()) {
        (Ok(x), Ok(y)) => x.as_slice() == y.as_slice(),
        _ => false,
    }
}

/// Why an ocsp status could not be determined.
///
/// The distinction matters for the response code: a request that cannot be understood is
/// `malformedRequest`, while a database that would not answer is `internalError`. Reporting
/// either as the other leaks the wrong information, and reporting a failed lookup as "good"
/// would let a revoked certificate pass.
#[derive(Debug)]
pub enum OcspStatusError {
    /// The request asked for something this responder cannot compute
    Malformed,
    /// The backing store could not be consulted
    Internal,
}

/// Errors that can occur when signing a csr
#[derive(Debug)]
#[allow(dead_code)]
pub enum CertificateSigningError {
    /// The requested csr does not exist
    CsrDoesNotExist,
    /// Unable to delete the request after processing
    FailedToDeleteRequest,
    /// The issuer is unable to sign
    UnableToSign,
    /// The generated x509 cert is unusable for some reason
    UndecipherableX509Generated,
}

/// The types of methods that can be specified by authority info access
#[derive(Debug)]
pub enum AuthorityInfoAccess {
    /// Info is by ocsp provider at the specified url
    Ocsp(String),
    /// Unknown authority info access
    Unknown(String),
}

impl TryFrom<&AccessDescription> for AuthorityInfoAccess {
    type Error = ();
    fn try_from(value: &AccessDescription) -> Result<Self, Self::Error> {
        let s = match &value.access_location {
            x509_cert::ext::pkix::name::GeneralName::OtherName(_a) => {
                return Err(());
            }
            x509_cert::ext::pkix::name::GeneralName::Rfc822Name(_a) => {
                return Err(());
            }
            x509_cert::ext::pkix::name::GeneralName::DnsName(a) => {
                let s: &str = a.as_ref();
                s.to_string()
            }
            x509_cert::ext::pkix::name::GeneralName::DirectoryName(_a) => {
                return Err(());
            }
            x509_cert::ext::pkix::name::GeneralName::EdiPartyName(_a) => {
                return Err(());
            }
            x509_cert::ext::pkix::name::GeneralName::UniformResourceIdentifier(a) => {
                let s: &str = a.as_ref();
                s.to_string()
            }
            x509_cert::ext::pkix::name::GeneralName::IpAddress(a) => {
                String::from_utf8(a.as_bytes().to_vec()).map_err(|_| ())?
            }
            x509_cert::ext::pkix::name::GeneralName::RegisteredId(_a) => {
                return Err(());
            }
        };
        if value.access_method == OID_OCSP.to_const() {
            Ok(Self::Ocsp(s))
        } else {
            Ok(Self::Unknown(s))
        }
    }
}

/// The types of attributes that can be present in a certificate
#[allow(dead_code)]
pub enum CertAttribute {
    /// The alternate names for the certificate
    SubjectAlternativeName(Vec<String>),
    /// The subject key identifier
    SubjectKeyIdentifier(Vec<u8>),
    /// What the certificate can be used for
    ExtendedKeyUsage(Vec<cert_common::ExtendedKeyUsage>),
    /// The basic constraints extension
    BasicContraints {
        /// Is this certificate a certificate authority
        ca: bool,
        /// How deep can the nesting of certificate authorities go?
        path_len: u8,
    },
    /// Authority info access
    AuthorityInfoAccess(Vec<AuthorityInfoAccess>),
    /// All other types of attributes
    Unrecognized(Oid, der::asn1::OctetString),
}

impl CertAttribute {
    #[allow(dead_code)]
    /// Build a cert attribute from an oid and octetstring
    pub fn with_oid_and_data(oid: Oid, data: der::asn1::OctetString) -> Result<Self, ()> {
        if oid == *OID_CERT_EXTENDED_KEY_USAGE {
            let oids: Vec<yasna::models::ObjectIdentifier> =
                yasna::parse_der(data.as_bytes(), |r: yasna::BERReader<'_, '_>| {
                    r.collect_sequence_of(|r| r.read_oid())
                })
                .map_err(|_| ())?;
            let eku = oids
                .iter()
                .map(|o| Oid::from_yasna(o.clone()).into())
                .collect();
            Ok(Self::ExtendedKeyUsage(eku))
        } else if oid == *OID_CERT_ALTERNATIVE_NAME {
            let names: Vec<String> = yasna::parse_der(data.as_bytes(), |r| {
                r.collect_sequence_of(|r| {
                    let der = r.read_tagged_der()?;
                    let string = String::from_utf8(der.value().to_vec())
                        .map_err(|_| yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid))?;
                    Ok(string)
                })
            })
            .map_err(|_| ())?;
            Ok(Self::SubjectAlternativeName(names))
        } else if oid == *OID_CERT_SUBJECT_KEY_IDENTIFIER {
            let data: Vec<u8> = yasna::decode_der(data.as_bytes()).map_err(|_| ())?;
            Ok(Self::SubjectKeyIdentifier(data))
        } else if oid == *OID_CERT_BASIC_CONSTRAINTS {
            let (ca, len) = yasna::parse_der(data.as_bytes(), |r| {
                r.read_sequence(|r| {
                    let ca = r.next().read_bool()?;
                    let len = r.next().read_u8()?;
                    Ok((ca, len))
                })
            })
            .map_err(|_| ())?;
            Ok(Self::BasicContraints { ca, path_len: len })
        } else if oid == *OID_PKIX_AUTHORITY_INFO_ACCESS {
            use der::Decode;
            let aia = x509_cert::ext::pkix::AuthorityInfoAccessSyntax::from_der(data.as_bytes())
                .map_err(|_| ())?;
            let aias: Vec<AuthorityInfoAccess> = aia
                .0
                .iter()
                .map(|a| a.try_into().map_err(|_| ()).unwrap()) //TODO remove this unwrap
                .collect();
            Ok(Self::AuthorityInfoAccess(aias))
        } else {
            Ok(Self::Unrecognized(oid, data))
        }
    }
}

/// Contains a user signing request for a certificate
#[derive(serde::Deserialize, serde::Serialize)]
pub struct CsrRejection {
    /// The actual certificate request in pem format
    cert: String,
    /// The name of the person issuing the request
    name: String,
    /// The email of the person issuing the request
    email: String,
    /// The phone number of the person issuing the request
    phone: String,
    /// The reason for rejection
    pub rejection: String,
    /// The serial number for the csr
    pub serial: Vec<u8>,
}

impl CsrRejection {
    #[allow(dead_code)]
    /// Build a new Self, with the csr and the reason.
    pub fn from_csr_with_reason(csr: CsrRequest, reason: &String) -> Self {
        Self {
            cert: csr.cert,
            name: csr.name,
            email: csr.email,
            phone: csr.phone,
            rejection: reason.to_owned(),
            serial: csr.sn,
        }
    }
}

/// Contains a user signing request for a certificate
#[derive(serde::Deserialize, serde::Serialize)]
pub struct SshRejection {
    /// The principals for the ssh cert
    principals: Vec<String>,
    /// The name of the person issuing the request
    name: String,
    /// The email of the person issuing the request
    email: String,
    /// The phone number of the person issuing the request
    phone: String,
    /// The reason for rejection
    pub rejection: String,
    /// The id for the csr
    pub id: i64,
}

impl SshRejection {
    /// Build a new Self, with the csr and the reason.
    pub fn from_csr_with_reason(csr: SshRequest, reason: &String) -> Self {
        Self {
            principals: csr.principals.clone(),
            name: csr.name,
            email: csr.email,
            phone: csr.phone,
            rejection: reason.to_owned(),
            id: csr.id,
        }
    }
}

/// The database form of an entry
pub struct DbEntry<'a> {
    /// The row contents
    pub row_data: &'a DbRow,
}

impl<'a> DbEntry<'a> {
    #[allow(dead_code)]
    /// Construct a new Self from a row returned by any backend
    pub fn new(row: &'a DbRow) -> Self {
        Self { row_data: row }
    }
}

impl<'a> From<DbEntry<'a>> for String {
    fn from(val: DbEntry<'a>) -> Self {
        val.row_data.get::<String>(0).unwrap()
    }
}

/// TODO: Convert to tryfrom
impl<'a> From<DbEntry<'a>> for CsrRequest {
    fn from(val: DbEntry<'a>) -> Self {
        Self {
            cert: val.row_data.get(4).unwrap(),
            name: val.row_data.get(1).unwrap(),
            email: val.row_data.get(2).unwrap(),
            phone: val.row_data.get(3).unwrap(),
            id: val.row_data.get(0).unwrap(),
            sn: val.row_data.get(8).unwrap(),
        }
    }
}

/// TODO: Convert to tryfrom
impl<'a> From<DbEntry<'a>> for SshRequest {
    fn from(val: DbEntry<'a>) -> Self {
        let p: String = val.row_data.get(5).unwrap();
        Self {
            name: val.row_data.get(1).unwrap(),
            email: val.row_data.get(2).unwrap(),
            phone: val.row_data.get(3).unwrap(),
            id: val.row_data.get(0).unwrap(),
            pubkey: val.row_data.get(4).unwrap(),
            principals: p.lines().map(|a| a.to_string()).collect(),
            comment: val.row_data.get(6).unwrap(),
            usage: val.row_data.get(7).unwrap(),
            // The serial is the column appended by the join on the serials table. Requests
            // saved before serials were tracked for ssh have no join row, so default to empty.
            sn: val.row_data.get(10).unwrap_or_default(),
        }
    }
}

impl<'a> TryFrom<DbEntry<'a>> for CsrRejection {
    type Error = DbError;
    fn try_from(val: DbEntry<'a>) -> Result<Self, Self::Error> {
        Ok(Self {
            cert: val.row_data.get(4)?,
            name: val.row_data.get(1)?,
            email: val.row_data.get(2)?,
            phone: val.row_data.get(3)?,
            rejection: val.row_data.get(5)?,
            serial: val.row_data.get(7)?,
        })
    }
}

/// TODO: Convert to tryfrom
impl<'a> From<DbEntry<'a>> for SshRejection {
    fn from(val: DbEntry<'a>) -> Self {
        let p: String = val.row_data.get(5).unwrap();
        Self {
            name: val.row_data.get(1).unwrap(),
            email: val.row_data.get(2).unwrap(),
            phone: val.row_data.get(3).unwrap(),
            id: val.row_data.get(0).unwrap(),
            principals: p.lines().map(|a| a.to_string()).collect(),
            rejection: val.row_data.get(8).unwrap(),
        }
    }
}

/// Represents a raw certificate signing request, in pem format
pub struct RawCsrRequest {
    /// The csr, in pem format
    pub pem: String,
}

/// Errors that can occur when verifying a signature
pub enum SignatureVerifyError {
    /// The signature is invalid
    SignatureVerificationFailed,
    /// The mechanism for signing is not supported
    UnsupportedSignatureMechanism,
    /// The csr is invalid
    InvalidCsr,
}

impl RawCsrRequest {
    /// Verifies the signature on the request
    pub fn verify_request(&self) -> Result<(), SignatureVerifyError> {
        let pem = pem::parse(&self.pem).unwrap();
        let der = pem.contents();
        let parsed = yasna::parse_der(der, |r| {
            let info = r.read_sequence(|r| {
                let a = r.next().read_der()?;
                let (sig_alg, sig_param) = r.next().read_sequence(|r| {
                    let alg = r.next().read_oid()?;
                    let param = if alg == OID_PKCS1_SHA256_RSA_ENCRYPTION.to_yasna() {
                        r.next().read_null()?;
                        Ok(der::asn1::Any::null())
                    } else if alg == OID_ECDSA_P384_SHA384_SIGNING.to_yasna() {
                        Ok(der::asn1::Any::null())
                    } else {
                        Err(yasna::ASN1Error::new(yasna::ASN1ErrorKind::Invalid))
                    }?;
                    Ok((alg, param))
                })?;
                let (sig, _) = r.next().read_bitvec_bytes()?;
                Ok((a, sig_alg, sig_param, sig))
            })?;
            Ok(info)
        });
        if let Ok((info, alg, alg_param, sig)) = parsed {
            use der::Decode;
            use der::Encode;
            use yasna::parse_der;
            let cinfo = x509_cert::request::CertReqInfo::from_der(&info)
                .map_err(|_| SignatureVerifyError::InvalidCsr)?;
            let pubkey = cinfo.public_key.subject_public_key;
            let pder = pubkey
                .to_der()
                .map_err(|_| SignatureVerifyError::InvalidCsr)?;
            let pkey = parse_der(&pder, |r| {
                let (data, _size) = r.read_bitvec_bytes()?;
                Ok(data)
            })
            .map_err(|_| SignatureVerifyError::InvalidCsr)?;

            let signature = if let Ok(alg) = alg.try_into() {
                InternalSignature::make_ring(alg, pkey, info, sig)
            } else {
                return Err(SignatureVerifyError::UnsupportedSignatureMechanism);
            };
            signature.verify().map_err(|_| {
                service::log::error!("Error verifying the signature2 on the csr 1");
                SignatureVerifyError::SignatureVerificationFailed
            })
        } else {
            Err(SignatureVerifyError::InvalidCsr)
        }
    }
}

/// Contains a user signing request for a certificate
#[derive(Clone, serde::Deserialize, serde::Serialize)]
pub struct SshRequest {
    /// The public key of the ssh key
    pub pubkey: String,
    /// Requested usage for the key (see `ssh_key::certificate::CertType`)
    pub usage: u32,
    /// The principals for the ssh key
    pub principals: Vec<String>,
    /// The comment for the certificate
    pub comment: String,
    /// The name of the person issuing the request
    pub name: String,
    /// The email of the person issuing the request
    pub email: String,
    /// The phone number of the person issuing the request
    pub phone: String,
    /// The id of the request
    pub id: i64,
    /// The serial number of the certificate request
    pub sn: Vec<u8>,
}

/// Contains a user signing request for a certificate
#[derive(Clone, serde::Deserialize, serde::Serialize)]
pub struct CsrRequest {
    /// The actual certificate request in pem format
    pub cert: String,
    /// The name of the person issuing the request
    pub name: String,
    /// The email of the person issuing the request
    pub email: String,
    /// The phone number of the person issuing the request
    pub phone: String,
    /// The id of the request
    pub id: i64,
    /// The serial number of the certificate request
    pub sn: Vec<u8>,
}

/// The components of the sha384 oid, 2.16.840.1.101.3.4.2.2
const OID_SHA384: [u64; 9] = [2, 16, 840, 1, 101, 3, 4, 2, 2];

/// The ways to hash data for the certificate checks
pub enum HashType {
    /// Use the sha1 algorithm
    Sha1,
    /// Use the sha256 algorithm
    Sha256,
    /// Use the sha384 algorithm
    Sha384,
    /// Unknown algorithm
    Unknown,
}

impl HashType {
    /// Perform a hash on the specified data
    pub fn hash(&self, data: &[u8]) -> Option<Vec<u8>> {
        match self {
            HashType::Unknown => None,
            HashType::Sha1 => {
                use sha1::{Digest, Sha1};
                let mut hasher = Sha1::new();
                hasher.update(data);
                Some(hasher.finalize().to_vec())
            }
            HashType::Sha256 => {
                use sha2::{Digest, Sha256};
                let mut hasher = Sha256::new();
                hasher.update(data);
                Some(hasher.finalize().to_vec())
            }
            HashType::Sha384 => {
                use sha2::{Digest, Sha384};
                let mut hasher = Sha384::new();
                hasher.update(data);
                Some(hasher.finalize().to_vec())
            }
        }
    }
}

/// Represents a type that can be good, an error, or non-existent.
#[allow(dead_code)]
pub enum MaybeError<T, E> {
    /// The element is good
    Ok(T),
    /// There was an error getting the element
    Err(E),
    /// The item does not exist
    None,
}

impl From<std::io::Error> for CertificateLoadingError {
    fn from(value: std::io::Error) -> Self {
        match value.kind() {
            std::io::ErrorKind::NotFound => {
                CertificateLoadingError::DoesNotExist("Certificate io error".to_string())
            }
            std::io::ErrorKind::PermissionDenied => {
                CertificateLoadingError::CantOpen("unknown Permission denied".to_string())
            }
            _ => CertificateLoadingError::OtherIo("unknown".to_string(), value.to_string()),
        }
    }
}

/// A representation of a signature that can be verified
#[derive(Debug)]
pub enum InternalSignature {
    /// A ring based signature
    Ring {
        /// The public key
        key: ring::signature::UnparsedPublicKey<Vec<u8>>,
        /// The message that was signed
        message: Vec<u8>,
        /// The signature on that message
        sig: Vec<u8>,
    },
    /// an ssh based signature
    Ssh {
        /// The public key
        key: ssh_key::public::PublicKey,
        /// The namespace for the signature
        namespace: String,
        /// The message that was signed
        message: Vec<u8>,
        /// The signature for the message
        sig: Box<ssh_key::SshSig>,
    },
}

impl InternalSignature {
    /// Verify the signature as valid
    pub fn verify(&self) -> Result<(), ()> {
        match self {
            Self::Ring { key, message, sig } => key.verify(message, sig).map_err(|_| ()),
            Self::Ssh {
                key,
                namespace,
                message,
                sig,
            } => key.verify(namespace, message, sig).map_err(|_| ()),
        }
    }

    /// Build a ring signature
    pub fn make_ring(
        algorithm: HttpsSigningMethod,
        key: Vec<u8>,
        message: Vec<u8>,
        sig: Vec<u8>,
    ) -> Self {
        let key = match algorithm {
            HttpsSigningMethod::EcdsaSha384 => ring::signature::UnparsedPublicKey::new(
                &ring::signature::ECDSA_P384_SHA384_ASN1,
                key,
            ),
            HttpsSigningMethod::RsaSha256 => ring::signature::UnparsedPublicKey::new(
                &ring::signature::RSA_PKCS1_2048_8192_SHA256,
                key,
            ),
        };
        Self::Ring { key, message, sig }
    }

    /// Build an ssh signature
    pub fn make_ssh() -> Self {
        todo!();
    }
}

/// The options required to build a signing request for a certificate
pub struct SigningRequestParams {
    /// The hsm to used when using the hsm to generate a certificate
    pub hsm: Option<Arc<crate::hsm2::SecurityModule>>,
    /// The signing method
    pub t: HttpsSigningMethod,
    /// The name of the certificate
    pub name: String,
    /// The common name for the certificate
    pub common_name: String,
    /// The subject alternative names
    pub names: Vec<String>,
    /// Extensions for the certificate
    pub extensions: Vec<rcgen::CustomExtension>,
    /// The id for the certificate
    pub id: i64,
    /// The number of days the certificate should be valid
    pub days_valid: u32,
}

impl SigningRequestParams {
    /// Construct a signing request based on what options are present
    pub fn generate_request(&self) -> CaCertificateToBeSigned {
        let mut extensions = self.extensions.clone();
        let mut params = rcgen::CertificateParams::new(self.names.clone()).unwrap();
        params.distinguished_name = rcgen::DistinguishedName::new();
        params
            .distinguished_name
            .push(rcgen::DnType::CommonName, self.common_name.clone());
        params.not_before = time::OffsetDateTime::now_utc();
        params.not_after = params.not_before + time::Duration::days(self.days_valid as i64);
        params.custom_extensions.append(&mut extensions);
        let mut sn = [0; 20];
        for (i, b) in self.id.to_le_bytes().iter().enumerate() {
            sn[i] = *b;
        }
        if let Some(hsm) = &self.hsm {
            let keypair = hsm
                .generate_https_keypair(&self.name, self.t, 4096)
                .unwrap();
            let csr = params.serialize_request(&keypair).unwrap();
            let csr_der = csr.der();
            let mut csr = rcgen::CertificateSigningRequestParams::from_der(csr_der).unwrap();
            let snr = rcgen::SerialNumber::from_slice(&sn);
            csr.params.serial_number = Some(snr);

            CaCertificateToBeSigned {
                algorithm: self.t,
                medium: CaCertificateStorage::Nowhere,
                csr,
                keypair: Some(Keypair::Hsm(keypair)),
                name: self.name.clone(),
                serial: sn.to_vec(),
            }
        } else {
            let (keypair, priva) = self.t.generate_keypair(4096).unwrap();
            let csr = params.serialize_request(&keypair).unwrap();
            let csr_der = csr.der();
            let mut csr = rcgen::CertificateSigningRequestParams::from_der(csr_der).unwrap();
            let snr = rcgen::SerialNumber::from_slice(&sn);
            csr.params.serial_number = Some(snr);

            CaCertificateToBeSigned {
                algorithm: self.t,
                medium: CaCertificateStorage::Nowhere,
                csr,
                keypair: Some(Keypair::NotHsm(priva)),
                name: self.name.clone(),
                serial: sn.to_vec(),
            }
        }
    }
}

/// Show the revoked reason for a certificate
pub fn do_show_revoked(
    b: &mut html::root::builders::BodyBuilder,
    r: Option<ocsp::response::CrlReason>,
) {
    if let Some(r) = r {
        match r {
            ocsp::response::CrlReason::OcspRevokeUnspecified => {
                b.text("REVOKED: Unspecified reason").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeKeyCompromise => {
                b.text("REVOKED: Key compromised").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeCaCompromise => {
                b.text("REVOKED: Ca compromised").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeAffChanged => {
                b.text("REVOKED: Affinity changed").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeSuperseded => {
                b.text("REVOKED: Superseded").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeCessOperation => {
                b.text("REVOKED: Cessation of operations").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeCertHold => {
                b.text("REVOKED: Certificate hold").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeRemoveFromCrl => {
                b.text("REVOKED: Removed from crl").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokePrivWithdrawn => {
                b.text("REVOKED: Privilege withdrawn").line_break(|a| a);
            }
            ocsp::response::CrlReason::OcspRevokeAaCompromise => {
                b.text("REVOKED: AA Compromised").line_break(|a| a);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Build the configuration of an ssh authority stored using `builder`
    fn configuration(builder: CaCertificateStorageBuilder) -> CaConfiguration {
        CaConfiguration {
            general: Some(crate::main_config::GeneralSettings::default()),
            database: None,
            public_names: Vec::new(),
            http: None,
            https: None,
            sign_method: CertificateSigningMethod::Ssh(SshSigningMethod::Ed25519),
            path: builder,
            inferior_to: None,
            san: Vec::new(),
            common_name: "test ssh authority".to_string(),
            days: 30,
            chain_length: 0,
            admin_access_password: "password".to_string(),
            admin_cert: CertificateType::Soft("password".to_string()),
            ocsp_signature: false,
            https_port: None,
            http_port: None,
            proxy: None,
            pki_name: None,
            debug_level: None,
            #[cfg(feature = "tpm2")]
            tpm2_required: false,
            security_config: None,
        }
    }

    /// Verify that rejecting an ssh request is written to storage.
    ///
    /// A rejection has to be readable back, must not be reported for a request that is
    /// still pending, and has to remove the request from the list an administrator works
    /// through.
    async fn ssh_rejections_are_persisted(builder: CaCertificateStorageBuilder) {
        let mut ca = Ca::init_from_config(&configuration(builder)).await.unwrap();

        let serial: Vec<u8> = (1..=20).collect();
        let request = SshRequest {
            pubkey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIP0000000000000000000000000000000000000000 test"
                .to_string(),
            usage: ssh_key::certificate::CertType::User.into(),
            principals: vec!["alice".to_string()],
            comment: "alice laptop".to_string(),
            name: "Alice".to_string(),
            email: "alice@example.com".to_string(),
            phone: "555-0100".to_string(),
            id: ca.get_new_request_id().await.unwrap(),
            sn: serial.clone(),
        };
        ca.save_ssh_request(&request).await.unwrap();

        // a request that is still pending is not rejected
        assert_eq!(
            ca.get_rejection_reason_by_serial(serial.clone()).await,
            None
        );

        ca.reject_ssh_request_by_serial(serial.clone(), &"key compromised".to_string())
            .await
            .unwrap();
        assert_eq!(
            ca.get_rejection_reason_by_serial(serial.clone()).await,
            Some("key compromised".to_string())
        );

        // a rejected request no longer waits for an administrator
        let mut pending = 0;
        ca.ssh_processing(|_index, _csr, _id| pending += 1).await;
        assert_eq!(pending, 0);

        // a request that does not exist is reported instead of silently accepted
        assert!(ca
            .reject_ssh_request_by_serial(vec![9; 20], &"nope".to_string())
            .await
            .is_err());
    }

    /// The storage of an authority that keeps nothing, used by tests that must not need a
    /// real backend.
    fn nowhere() -> CaCertificateStorage {
        CaCertificateStorage::Nowhere
    }

    /// An applet column of the given type.
    fn field(ty: crate::applets::FieldType, primary_key: bool) -> crate::applets::AppletTableField {
        crate::applets::AppletTableField {
            ty,
            primary_key,
            default: None,
        }
    }

    /// Every table an authority owns, whether it is built new or added by validation.
    const CA_TABLES: [&str; 11] = [
        "id",
        "serials",
        "hsm_labels",
        "p12",
        "csr",
        "sshr",
        "certs",
        "revoked",
        "searchable",
        "applets",
        "group_membership",
    ];

    /// The tables whose ids are assigned by the backend rather than by the authority.
    const GENERATED_ID_TABLES: [&str; 3] = ["id", "applets", "group_membership"];

    #[test]
    fn an_authoritys_tables_are_named_in_both_dialects() {
        for table in CA_TABLES {
            assert!(
                create_table(table, Dialect::Sqlite, false).is_some(),
                "{table}"
            );
            #[cfg(feature = "mysql")]
            assert!(
                create_table(table, Dialect::Mysql, false).is_some(),
                "{table}"
            );
        }
        assert_eq!(create_table("not_a_table", Dialect::Sqlite, false), None);
    }

    #[test]
    fn an_existing_database_is_validated_without_replacing_tables() {
        let built = create_table("certs", Dialect::Sqlite, false).unwrap();
        let validated = create_table("certs", Dialect::Sqlite, true).unwrap();
        assert!(built.starts_with("CREATE TABLE certs"), "{built}");
        assert!(
            validated.starts_with("CREATE TABLE IF NOT EXISTS certs"),
            "{validated}"
        );
    }

    #[test]
    fn sqlite_tables_use_the_types_sqlite_assigns_ids_with() {
        for table in CA_TABLES {
            let sql = create_table(table, Dialect::Sqlite, false).unwrap();
            assert!(sql.contains("INTEGER PRIMARY KEY"), "{sql}");
        }
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_tables_avoid_the_sqlite_only_definitions() {
        for table in CA_TABLES {
            let sql = create_table(table, Dialect::Mysql, false).unwrap();
            // sqlite types an auto assigned key as `INTEGER PRIMARY KEY`, which mysql would
            // read as an ordinary integer key it expects the client to fill in.
            assert!(!sql.contains("INTEGER PRIMARY KEY"), "{sql}");
            // A mysql BLOB holds 64k, which is not enough for a certificate or a p12.
            assert!(!sql.contains(" BLOB"), "{sql}");
            assert!(sql.contains("BIGINT"), "{sql}");
        }
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_only_assigns_ids_to_the_tables_that_need_it() {
        for table in CA_TABLES {
            let sql = create_table(table, Dialect::Mysql, false).unwrap();
            if GENERATED_ID_TABLES.contains(&table) {
                assert!(sql.contains("AUTO_INCREMENT"), "{sql}");
            } else {
                // The authority supplies these ids itself, so a second auto assigned column
                // would be both wrong and refused by the server.
                assert!(!sql.contains("AUTO_INCREMENT"), "{sql}");
            }
        }
    }

    #[test]
    fn sqlite_columns_use_the_sqlite_types() {
        use crate::applets::FieldType;
        assert_eq!(
            field_descriptor("a", &field(FieldType::Integer, false), Dialect::Sqlite),
            "`a` INTEGER "
        );
        assert_eq!(
            field_descriptor("a", &field(FieldType::Text, false), Dialect::Sqlite),
            "`a` TEXT "
        );
        assert_eq!(
            field_descriptor("a", &field(FieldType::Blob, false), Dialect::Sqlite),
            "`a` BLOB "
        );
        assert_eq!(
            field_descriptor("a", &field(FieldType::Integer, true), Dialect::Sqlite),
            "`a` INTEGER PRIMARY KEY "
        );
        assert_eq!(
            field_descriptor("a", &field(FieldType::Blob, true), Dialect::Sqlite),
            "`a` BLOB PRIMARY KEY "
        );
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_columns_can_actually_be_created() {
        use crate::applets::FieldType;
        assert_eq!(
            field_descriptor("a", &field(FieldType::Integer, false), Dialect::Mysql),
            "`a` BIGINT "
        );
        assert_eq!(
            field_descriptor("a", &field(FieldType::Text, false), Dialect::Mysql),
            "`a` TEXT "
        );
        // Anything that is not a key still has to hold a whole certificate.
        assert_eq!(
            field_descriptor("a", &field(FieldType::Blob, false), Dialect::Mysql),
            "`a` LONGBLOB "
        );
        // The server refuses a BLOB used as a key unless a length is given. The only column
        // an applet keys on binary data is an application id, which is a few bytes.
        assert_eq!(
            field_descriptor("a", &field(FieldType::Blob, true), Dialect::Mysql),
            "`a` VARBINARY(255) PRIMARY KEY "
        );
        // sqlite assigns an integer primary key by itself, mysql has to be told to.
        assert_eq!(
            field_descriptor("a", &field(FieldType::Integer, true), Dialect::Mysql),
            "`a` BIGINT AUTO_INCREMENT PRIMARY KEY "
        );
    }

    /// Both backends have to accept a column named with a word the other one reserves.
    #[test]
    fn a_column_name_is_quoted_wherever_it_is_written() {
        use crate::applets::FieldType;
        for dialect in [
            Dialect::Sqlite,
            #[cfg(feature = "mysql")]
            Dialect::Mysql,
        ] {
            let described = field_descriptor("key", &field(FieldType::Blob, false), dialect);
            assert!(described.starts_with("`key` "), "{described}");
            for table in CA_TABLES {
                let sql = create_table(table, dialect, false).unwrap();
                assert!(sql.contains("`id`"), "{sql}");
            }
        }
    }

    #[test]
    fn sqlite_replaces_a_row_with_replace_into() {
        assert_eq!(
            upsert_sql(Dialect::Sqlite, "searchable", &["id", "cn"]),
            "REPLACE INTO searchable (id, cn) VALUES (?, ?)"
        );
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_replaces_a_row_with_an_updating_insert() {
        // Mysql has no REPLACE INTO that is safe to use here, so the same effect is written
        // as an insert that overwrites everything except the key.
        assert_eq!(
            upsert_sql(Dialect::Mysql, "searchable", &["id", "cn", "country"]),
            "INSERT INTO searchable (id, cn, country) VALUES (?, ?, ?) ON DUPLICATE KEY \
             UPDATE cn=VALUES(cn), country=VALUES(country)"
        );
    }

    #[test]
    fn an_absent_string_is_stored_as_null() {
        assert_eq!(
            DbValue::opt_text(Some("x".to_string())),
            DbValue::Text("x".to_string())
        );
        assert_eq!(DbValue::opt_text(None), DbValue::Null);
    }

    #[test]
    fn cells_convert_to_the_types_the_authority_reads() {
        assert_eq!(i64::from_cell(&DbCell::Int(7)).unwrap(), 7);
        assert_eq!(u8::from_cell(&DbCell::Int(7)).unwrap(), 7);
        // A mysql server hands back text columns as bytes, so both have to read as text.
        assert_eq!(
            String::from_cell(&DbCell::Blob(b"label".to_vec())).unwrap(),
            "label"
        );
        assert_eq!(
            String::from_cell(&DbCell::Text("label".to_string())).unwrap(),
            "label"
        );
        assert_eq!(
            Vec::<u8>::from_cell(&DbCell::Text("bytes".to_string())).unwrap(),
            b"bytes".to_vec()
        );
        assert_eq!(Option::<i64>::from_cell(&DbCell::Null).unwrap(), None);
        assert_eq!(Option::<i64>::from_cell(&DbCell::Int(3)).unwrap(), Some(3));
        // A value that cannot be the requested type is an error rather than a wrong answer.
        assert!(i64::from_cell(&DbCell::Text("no".to_string())).is_err());
        assert!(u8::from_cell(&DbCell::Int(300)).is_err());
    }

    #[test]
    fn rows_are_read_by_column_position() {
        let row = DbRow::new(vec![
            DbCell::Int(1),
            DbCell::Blob(b"der".to_vec()),
            DbCell::Null,
        ]);
        assert_eq!(row.get::<i64>(0).unwrap(), 1);
        assert_eq!(row.get::<Vec<u8>>(1).unwrap(), b"der".to_vec());
        assert_eq!(row.get::<Option<String>>(2).unwrap(), None);
        // Reading past the last column is an error rather than a panic, because the
        // authority reads joined rows by position and a table may have fewer columns than
        // the join it was written for.
        assert!(row.get::<i64>(3).is_err());
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_parameters_are_handed_to_the_server_in_its_own_form() {
        let values = to_mysql_values(&[
            DbValue::Null,
            DbValue::int(4),
            DbValue::Text("text".to_string()),
            DbValue::Blob(vec![1, 2]),
        ]);
        assert_eq!(values[0], mysql::Value::NULL);
        assert_eq!(values[1], mysql::Value::Int(4));
        // Text and binary data are indistinguishable on the way to the server.
        assert_eq!(values[2], mysql::Value::Bytes(b"text".to_vec()));
        assert_eq!(values[3], mysql::Value::Bytes(vec![1, 2]));
    }

    #[cfg(feature = "mysql")]
    #[test]
    fn mysql_results_are_normalized_like_sqlite_ones() {
        assert_eq!(from_mysql_value(mysql::Value::NULL), DbCell::Null);
        assert_eq!(from_mysql_value(mysql::Value::Int(4)), DbCell::Int(4));
        assert_eq!(from_mysql_value(mysql::Value::UInt(4)), DbCell::Int(4));
        assert_eq!(
            from_mysql_value(mysql::Value::Double(1.5)),
            DbCell::Real(1.5)
        );
        assert_eq!(
            from_mysql_value(mysql::Value::Bytes(vec![9])),
            DbCell::Blob(vec![9])
        );
    }

    #[tokio::test]
    async fn storage_held_nowhere_accepts_writes_and_returns_nothing() {
        let storage = nowhere();
        storage
            .execute(
                "INSERT INTO certs (id, der) VALUES (?, ?)",
                &[DbValue::int(1), DbValue::Blob(vec![1])],
            )
            .await
            .expect("an authority stored nowhere accepts any statement");
        assert!(storage
            .query("SELECT der FROM certs", &[])
            .await
            .expect("a query has no rows")
            .is_empty());
        assert!(storage
            .query_one("SELECT der FROM certs", &[])
            .await
            .is_err());
        assert!(storage
            .query_scalar::<i64>("SELECT COUNT(*) FROM certs", &[])
            .await
            .is_err());
        assert!(storage
            .insert_returning_id("INSERT INTO certs (id) VALUES (?)", &[DbValue::int(1)])
            .await
            .is_err());
        assert_eq!(storage.next_id().await, None);
        // The statement built for it is still readable, because building an authority asks
        // for the sql before it knows where the authority will be kept.
        assert!(storage
            .upsert_statement("searchable", &["id", "cn"])
            .contains("searchable"));
    }

    /// The settings for a mysql server a test may use, if one was named.
    ///
    /// `RUST_IOT_MYSQL_URL` names a database in the form
    /// `mysql://user:password@server[:port]/database` that the tests are allowed to drop
    /// every table in. Without it the tests that need a server are skipped, so a normal
    /// `cargo test` run does not require anything to be listening.
    #[cfg(feature = "mysql")]
    fn mysql_settings() -> Option<DatabaseSettings> {
        let url = std::env::var("RUST_IOT_MYSQL_URL").ok()?;
        let (credentials, host_and_database) = url.strip_prefix("mysql://")?.rsplit_once('@')?;
        let (username, password) = credentials.split_once(':').unwrap_or((credentials, ""));
        let (host, database) = host_and_database.split_once('/')?;
        Some(DatabaseSettings {
            username: username.to_string(),
            password: userprompt::Password2::new(password.to_string()),
            name: database.to_string(),
            url: host.to_string(),
        })
    }

    /// Build a backend with any tables an earlier run left behind removed.
    ///
    /// A sqlite authority lives in a temporary file that is always new, but a server holds
    /// its tables until they are dropped, and building an authority creates them without
    /// asking first.
    async fn clean_storage(builder: &CaCertificateStorageBuilder) -> CaCertificateStorage {
        let storage = builder.build().await.expect("the backend is reachable");
        let _ = storage.drop_tables().await;
        storage
    }

    /// Build a fresh backend and initialize it the way a new authority would.
    async fn initialized(builder: &CaCertificateStorageBuilder) -> CaCertificateStorage {
        let mut storage = clean_storage(builder).await;
        let config = configuration(builder.clone());
        storage
            .init(&config)
            .await
            .expect("the tables of a new authority are created");
        storage
    }

    /// Everything a storage backend has to get right, run against `storage`.
    ///
    /// This is the contract the authority relies on, so it is run against every backend that
    /// is compiled in rather than only against the one that was written first.
    async fn backend_contract(storage: &CaCertificateStorage) {
        // An id is allocated by the backend and has to increase.
        let first = storage.next_id().await.expect("an id is allocated");
        let second = storage.next_id().await.expect("another id is allocated");
        assert!(second > first, "{first} then {second}");

        // Text survives a round trip.
        storage
            .execute(
                "INSERT INTO hsm_labels (id, label) VALUES (?, ?)",
                &[DbValue::int(first), DbValue::Text("a label".to_string())],
            )
            .await
            .unwrap();
        let label: String = storage
            .query_scalar(
                "SELECT label FROM hsm_labels WHERE id=?",
                &[DbValue::int(first)],
            )
            .await
            .unwrap();
        assert_eq!(label, "a label");

        // Binary data survives, including the bytes a certificate is made of, and can be
        // selected by value.
        let der = vec![0u8, 1, 2, 250, 255];
        storage
            .execute(
                "INSERT INTO serials (id, serial) VALUES (?, ?)",
                &[DbValue::int(first), DbValue::Blob(der.clone())],
            )
            .await
            .unwrap();
        let read: Vec<u8> = storage
            .query_scalar(
                "SELECT serial FROM serials WHERE id=?",
                &[DbValue::int(first)],
            )
            .await
            .unwrap();
        assert_eq!(read, der);
        let found: i64 = storage
            .query_scalar(
                "SELECT id FROM serials WHERE serial=?",
                &[DbValue::Blob(der.clone())],
            )
            .await
            .unwrap();
        assert_eq!(found, first);

        // A column left empty reads back as nothing rather than as a failure or a zero.
        storage
            .execute(
                "INSERT INTO revoked (id, date, reason) VALUES (?, ?, ?)",
                &[
                    DbValue::int(first),
                    DbValue::Text("2026;1;2;3;4;5".to_string()),
                    DbValue::Null,
                ],
            )
            .await
            .unwrap();
        let reason: Option<u32> = storage
            .query_scalar(
                "SELECT reason FROM revoked WHERE id=?",
                &[DbValue::int(first)],
            )
            .await
            .unwrap();
        assert_eq!(reason, None);

        // The authority reads joined rows by column position, which depends on both backends
        // expanding a starred table in the order the columns were declared.
        storage
            .execute(
                "INSERT INTO certs (id, der) VALUES (?, ?)",
                &[DbValue::int(first), DbValue::Blob(vec![3, 4])],
            )
            .await
            .unwrap();
        let row = storage
            .query_one(
                "SELECT certs.*, revoked.*, serials.serial from certs \
                 LEFT JOIN revoked ON certs.id = revoked.id \
                 LEFT JOIN serials ON certs.id=serials.id",
                &[],
            )
            .await
            .unwrap();
        assert_eq!(row.get::<i64>(0).unwrap(), first);
        assert_eq!(row.get::<Vec<u8>>(1).unwrap(), vec![3, 4]);
        assert_eq!(
            row.get::<Option<String>>(3).unwrap(),
            Some("2026;1;2;3;4;5".to_string())
        );
        assert_eq!(row.get::<Option<u32>>(4).unwrap(), None);
        assert_eq!(row.get::<Vec<u8>>(5).unwrap(), der);

        // A row stored under a key that is already taken replaces it instead of adding a
        // second one.
        let upsert = storage.upsert_statement(
            "searchable",
            &[
                "id",
                "cn",
                "country",
                "state",
                "locality",
                "organization",
                "ou",
            ],
        );
        for common_name in ["before", "after"] {
            storage
                .execute(
                    &upsert,
                    &[
                        DbValue::int(first),
                        DbValue::Text(common_name.to_string()),
                        DbValue::Null,
                        DbValue::Null,
                        DbValue::Null,
                        DbValue::Null,
                        DbValue::Null,
                    ],
                )
                .await
                .unwrap();
        }
        let rows: i64 = storage
            .query_scalar(
                "SELECT COUNT(*) FROM searchable WHERE id=?",
                &[DbValue::int(first)],
            )
            .await
            .unwrap();
        assert_eq!(rows, 1);
        let common_name: String = storage
            .query_scalar(
                "SELECT cn FROM searchable WHERE id=?",
                &[DbValue::int(first)],
            )
            .await
            .unwrap();
        assert_eq!(common_name, "after");

        // Paging through the certificates an authority has issued uses LIMIT/OFFSET.
        storage
            .execute(
                "INSERT INTO certs (id, der) VALUES (?, ?)",
                &[DbValue::int(second), DbValue::Blob(vec![5])],
            )
            .await
            .unwrap();
        let page = storage
            .query("SELECT id FROM certs ORDER BY id LIMIT 1 OFFSET 1", &[])
            .await
            .unwrap();
        assert_eq!(page.len(), 1);
        assert_eq!(page[0].get::<i64>(0).unwrap(), second);

        // A transaction that fails partway through leaves nothing committed. This
        // is what wrapping issuance buys, and the whole point is that rows never
        // exist that point at rows that were not written.
        let orphan = storage.next_id().await.expect("an id is allocated");
        let transaction = storage
            .transact(&[
                (
                    "INSERT INTO hsm_labels (id, label) VALUES (?, ?)",
                    &[
                        DbValue::int(orphan),
                        DbValue::Text("rolled back".to_string()),
                    ][..],
                ),
                (
                    "INSERT INTO no_such_table (id) VALUES (?)",
                    &[DbValue::int(orphan)][..],
                ),
            ])
            .await;
        assert!(transaction.is_err(), "the second statement cannot run");
        let left: i64 = storage
            .query_scalar(
                "SELECT COUNT(*) FROM hsm_labels WHERE id=?",
                &[DbValue::int(orphan)],
            )
            .await
            .unwrap();
        assert_eq!(left, 0, "the first statement rolls back with the second");

        // The durable audit trail exists, with the exact statement shape that
        // `Ca::audit_record` writes.
        let audit_id = storage.next_id().await.expect("an id is allocated");
        storage
            .execute(
                "INSERT INTO audit (id, date, actor, peer, action, serial, result) \
                 VALUES (?, ?, ?, ?, ?, ?, ?)",
                &[
                    DbValue::int(audit_id),
                    DbValue::Text("2026-12-22T00:00:00Z".to_string()),
                    DbValue::Text("CN=admin".to_string()),
                    DbValue::Text("127.0.0.1:1234".to_string()),
                    DbValue::Text("revoke".to_string()),
                    DbValue::Text("01af".to_string()),
                    DbValue::Text("ok".to_string()),
                ],
            )
            .await
            .expect("the audit table was created");
        let action: String = storage
            .query_scalar(
                "SELECT action FROM audit WHERE id=?",
                &[DbValue::int(audit_id)],
            )
            .await
            .unwrap();
        assert_eq!(action, "revoke");

        // The schema version this build expects is stamped on every backend.
        let version: i64 = storage
            .query_scalar("SELECT `version` FROM schema_version", &[])
            .await
            .expect("a schema version was stamped");
        assert_eq!(version, CaCertificateStorage::SCHEMA_VERSION);

        // A revoked certificate has to be found from the serial of the certificate that was
        // withdrawn, because that is the only thing an ocsp responder is asked about.
        let revoked_serial = vec![9u8; 20];
        storage
            .execute(
                "INSERT INTO serials (id, serial) VALUES (?, ?)",
                &[DbValue::int(second), DbValue::Blob(revoked_serial.clone())],
            )
            .await
            .unwrap();
        storage
            .execute(
                "INSERT INTO revoked (id, date, reason) VALUES (?, ?, ?)",
                &[
                    DbValue::int(second),
                    DbValue::Text("2026;1;2;3;4;5".to_string()),
                    DbValue::int(4),
                ],
            )
            .await
            .unwrap();
        let revoked = storage
            .revoked_by_serial(&revoked_serial)
            .await
            .expect("a revoked certificate is found by its serial");
        assert!(
            matches!(
                revoked.data.revocation_reason,
                Some(ocsp::response::CrlReason::OcspRevokeSuperseded)
            ),
            "the reason the certificate was withdrawn has to come back"
        );
        assert!(
            revoked
                .revoked
                .to_rfc3339()
                .starts_with("2026-01-02T03:04:05"),
            "the time it was withdrawn has to come back"
        );
        // A certificate that was never revoked has no record to hand back.
        assert!(storage.revoked_by_serial(&[7u8; 20]).await.is_err());

        // An applet table is built out of column descriptors, so both kinds of key an applet
        // uses have to be creatable, insertable and readable on every backend.
        for table in ["contract_integer_key", "contract_blob_key"] {
            storage
                .execute(&format!("DROP TABLE IF EXISTS {table}"), &[])
                .await
                .unwrap();
        }
        let integer_key =
            storage.get_field_descriptor("id", &field(crate::applets::FieldType::Integer, true));
        let blob_key =
            storage.get_field_descriptor("aid", &field(crate::applets::FieldType::Blob, true));
        let definition = storage
            .get_field_descriptor("definition", &field(crate::applets::FieldType::Text, false));
        storage
            .execute(
                &format!("CREATE TABLE contract_integer_key ({integer_key}, {definition})"),
                &[],
            )
            .await
            .unwrap();
        storage
            .execute(
                &format!("CREATE TABLE contract_blob_key ({blob_key}, {definition})"),
                &[],
            )
            .await
            .unwrap();

        // An applet supplies no id for a new file template, so the backend has to assign one
        // and hand it back.
        let generated = storage
            .insert_returning_id(
                "INSERT INTO contract_integer_key (definition) VALUES (?)",
                &[DbValue::Text("first".to_string())],
            )
            .await
            .expect("an id is assigned to a row that did not bring one");
        assert!(generated > 0);
        let read: String = storage
            .query_scalar(
                "SELECT definition FROM contract_integer_key WHERE id=?",
                &[DbValue::int(generated)],
            )
            .await
            .unwrap();
        assert_eq!(read, "first");

        // A key of a few binary bytes is stored and looked up by value.
        let aid = vec![0x04u8, 0xa2, 0x01];
        storage
            .execute(
                "INSERT INTO contract_blob_key (aid, definition) VALUES (?, ?)",
                &[
                    DbValue::Blob(aid.clone()),
                    DbValue::Text("an application".to_string()),
                ],
            )
            .await
            .unwrap();
        let name: String = storage
            .query_scalar(
                "SELECT definition FROM contract_blob_key WHERE aid=?",
                &[DbValue::Blob(aid)],
            )
            .await
            .unwrap();
        assert_eq!(name, "an application");

        // Destroying the backend has to remove the tables, so the same authority can be built
        // in the same place again.
        storage.drop_tables().await.expect("the tables are dropped");
        assert!(storage
            .query_scalar::<i64>("SELECT COUNT(*) FROM certs", &[])
            .await
            .is_err());
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_sqlite_backend_meets_the_storage_contract() {
        let dir = tempfile::TempDir::new().unwrap();
        let builder = CaCertificateStorageBuilder::Sqlite(dir.path().join("contract.sqlite"));
        let storage = initialized(&builder).await;
        backend_contract(&storage).await;
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    #[serial_test::serial(mysql_backend)]
    async fn a_mysql_backend_meets_the_storage_contract() {
        let Some(database) = mysql_settings() else {
            eprintln!("skipped: set RUST_IOT_MYSQL_URL to a database these tests may destroy");
            return;
        };
        let builder = CaCertificateStorageBuilder::Mysql(database);
        let storage = initialized(&builder).await;
        backend_contract(&storage).await;
    }

    /// Settings naming a mysql server nothing is listening for.
    #[cfg(feature = "mysql")]
    fn unreachable_mysql() -> DatabaseSettings {
        DatabaseSettings {
            username: "nobody".to_string(),
            password: userprompt::Password2::new("nopass".to_string()),
            name: "does_not_exist".to_string(),
            url: "127.0.0.1:1".to_string(),
        }
    }

    #[tokio::test]
    async fn an_authority_stored_nowhere_never_already_exists() {
        assert_eq!(
            CaCertificateStorageBuilder::Nowhere.exists().await,
            Some(false)
        );
    }

    /// An authority that is already stored somewhere must never be built over, because the
    /// cleanup done after a build that fails part way removes what was already there.
    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn an_existing_sqlite_authority_is_not_built_over() {
        let dir = tempfile::TempDir::new().unwrap();
        let builder = CaCertificateStorageBuilder::Sqlite(dir.path().join("exists.sqlite"));
        assert_eq!(builder.exists().await, Some(false));
        drop(initialized(&builder).await);
        assert_eq!(
            builder.exists().await,
            Some(true),
            "a database that has been built has to report itself as existing"
        );
        let error = Ca::init_from_config(&configuration(builder)).await;
        assert!(matches!(
            error,
            Err(CaLoadError::StorageError(
                StorageBuilderError::AlreadyExists
            ))
        ));
    }

    /// A server that cannot be asked the question must not be answered for it.
    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn an_unreachable_server_cannot_say_whether_an_authority_exists() {
        let builder = CaCertificateStorageBuilder::Mysql(unreachable_mysql());
        assert_eq!(
            builder.exists().await,
            None,
            "not being able to reach the server is not the same as it saying nothing is there"
        );
        // Building has to stop here rather than try and fail, because failing destroys the
        // storage it was pointed at, which may well hold an authority.
        let error = Ca::init_from_config(&configuration(builder)).await;
        assert!(matches!(
            error,
            Err(CaLoadError::StorageError(
                StorageBuilderError::UnableToVerifyStorage
            ))
        ));
    }

    #[cfg(feature = "mysql")]
    #[tokio::test]
    #[serial_test::serial(mysql_backend)]
    async fn an_existing_mysql_authority_is_not_built_over() {
        let Some(database) = mysql_settings() else {
            eprintln!("skipped: set RUST_IOT_MYSQL_URL to a database these tests may destroy");
            return;
        };
        let builder = CaCertificateStorageBuilder::Mysql(database);
        let _ = clean_storage(&builder).await;
        assert_eq!(builder.exists().await, Some(false));
        drop(initialized(&builder).await);
        assert_eq!(
            builder.exists().await,
            Some(true),
            "a server holding an authority has to report it, or the next build would drop it"
        );
        let error = Ca::init_from_config(&configuration(builder)).await;
        assert!(matches!(
            error,
            Err(CaLoadError::StorageError(
                StorageBuilderError::AlreadyExists
            ))
        ));
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn ssh_request_rejections_are_persisted() {
        let dir = tempfile::TempDir::new().unwrap();
        ssh_rejections_are_persisted(CaCertificateStorageBuilder::Sqlite(
            dir.path().join("test-db.sqlite"),
        ))
        .await;
    }

    /// The same test an authority has to pass on a mysql server as on a sqlite file.
    #[cfg(feature = "mysql")]
    #[tokio::test]
    #[serial_test::serial(mysql_backend)]
    async fn ssh_request_rejections_are_persisted_in_mysql() {
        let Some(database) = mysql_settings() else {
            eprintln!("skipped: set RUST_IOT_MYSQL_URL to a database these tests may destroy");
            return;
        };
        let builder = CaCertificateStorageBuilder::Mysql(database);
        // A server keeps its tables between runs, so whatever the last one left has to go
        // before the authority is built.
        let _ = clean_storage(&builder).await;
        ssh_rejections_are_persisted(builder).await;
    }

    /// An authority stored in mysql reports the dialect its statements have to be written in.
    #[cfg(feature = "mysql")]
    #[tokio::test]
    async fn a_mysql_backend_reports_the_mysql_dialect() {
        let Some(database) = mysql_settings() else {
            eprintln!("skipped: set RUST_IOT_MYSQL_URL to a database these tests may destroy");
            return;
        };
        let storage = CaCertificateStorageBuilder::Mysql(database)
            .build()
            .await
            .expect("the server is reachable");
        assert_eq!(storage.dialect(), Dialect::Mysql);
        assert!(storage
            .upsert_statement("searchable", &["id", "cn"])
            .contains("ON DUPLICATE KEY UPDATE"));
    }

    #[cfg(feature = "sqlite")]
    #[tokio::test]
    async fn a_sqlite_backend_reports_the_sqlite_dialect() {
        let dir = tempfile::TempDir::new().unwrap();
        let storage = CaCertificateStorageBuilder::Sqlite(dir.path().join("dialect.sqlite"))
            .build()
            .await
            .expect("a sqlite file can be opened");
        assert_eq!(storage.dialect(), Dialect::Sqlite);
        assert_eq!(
            storage.upsert_statement("searchable", &["id", "cn"]),
            "REPLACE INTO searchable (id, cn) VALUES (?, ?)"
        );
    }

    #[test]
    fn an_authority_stored_nowhere_speaks_the_plain_dialect() {
        assert_eq!(nowhere().dialect(), Dialect::Sqlite);
    }
}
