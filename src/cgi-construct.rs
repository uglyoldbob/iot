//! This is the page for constructing a configuration for the pki instance to run on cgi pages.

#![deny(missing_docs)]
#![deny(clippy::missing_docs_in_private_items)]
#![warn(unused_extern_crates)]
#![allow(unused)]
//For the html crate
#![recursion_limit = "512"]

pub mod applets;
mod ca;
mod cgi_security;
mod hsm2;
mod tpm2;
mod utility;
mod webserver;

mod main_config;
use crate::ca::{
    CaCertificateStorageBuilder, CaCertificateStorageBuilderAnswers, CertificateTypeAnswers,
    ProxyConfig,
};
use cert_common::{CertificateSigningMethod, HttpsSigningMethod, SshSigningMethod};
pub use main_config::{
    DatabaseSettings, MainConfiguration, SecretString, SecurityModuleConfiguration,
};

use std::{collections::HashMap, str::FromStr};

use base64::Engine;

use crate::{
    ca::{PkiConfigurationAnswers, StandaloneCaConfigurationAnswers},
    hsm2::SecurityModule,
    main_config::MainConfigurationAnswers,
};

#[derive(strum::FromRepr, Debug, PartialEq, Clone, Copy)]
#[repr(usize)]
enum BuildStep {
    Beginning,
    GetSecurityModuleType,
    GetHardwareSecurityOptions,
    ApplyHardwareSecurityOptions,
    GetSoftwareSecurityOptions,
    ApplySoftwareSecurityOptions,
    GetPublicNames,
    ApplyPublicNames,
    GetDatabaseConfig,
    ApplyDatabaseConfig,
    GetProxyConfig,
    ApplyProxyConfig,
    GetTpm2Config,
    ApplyTpm2Config,
    GetSigningMethod,
    GetHttpsSigning,
    GetSshSigning,
    ApplyHttpsSigningMethod,
    ApplySshSigningMethod,
    GetCertStoragePath,
    ApplyCertStoragePath,
    GetAdminType,
    GetExternalAdminCsr,
    ApplyExternalAdminCsr,
    GetSoftAdminCsr,
    ApplySoftAdminCsr,
    GetRemainingOptions,
    ApplyRemainingOptions,
    /// Present the summary and the tpm identity before anything is produced.
    Confirm,
    Finalize,
}

/// Take a secret out of the submitted form data.
///
/// The entry is removed from the map so that the pin or password does not linger in a plain
/// `String`, reachable by anything that walks the request, once the caller has wrapped it.
fn take_secret(map: &mut HashMap<String, String>, key: &str) -> Option<zeroize::Zeroizing<String>> {
    map.remove(key).map(zeroize::Zeroizing::new)
}

fn main() {
    /// Serve the single request this configuration tool was started for.
    async fn handle_request(request: cgi::Request) -> cgi::Response {
        let mut html = html::root::Html::builder();

        // Two gates ahead of anything else. This program produces the key that protects a
        // certificate authority, so it does nothing until an operator switches it on, and it
        // refuses to do anything over a connection that could be watched.
        if !cgi_security::enabled() {
            return cgi_security::refusal(&cgi_security::Refusal::Disabled);
        }
        if !cgi_security::transport_is_secure(
            request
                .headers()
                .get("x-forwarded-proto")
                .and_then(|v| v.to_str().ok()),
        ) {
            service::log::warn!("Refused a non https request to the configuration tool");
            return cgi_security::refusal(&cgi_security::Refusal::InsecureTransport);
        }

        let get_map = {
            let mut get_map = HashMap::new();
            let get_data = request.headers().get("x-cgi-query-string");
            if let Some(get_data) = get_data {
                let get_data = get_data.to_str().unwrap();
                let get_split = get_data.split('&');
                for get_elem in get_split {
                    let mut ele_split = get_elem.split('=').take(2);
                    let i1 = ele_split.next().unwrap_or_default();
                    let i2 = ele_split.next().unwrap_or_default();
                    get_map.insert(i1.to_owned(), i2.to_owned());
                }
            }
            get_map
        };

        let mut post_map = {
            let mut get_map = HashMap::new();
            if let Some(c) = request.headers().get("x-cgi-content-type") {
                if let Ok(c) = c.to_str() {
                    if "application/x-www-form-urlencoded" == c {
                        let body = request.body();
                        // The decoded body holds every pin and password this step collected,
                        // so it is erased when the map has been built rather than left for
                        // the allocator to reuse.
                        let get_data =
                            zeroize::Zeroizing::new(String::from_utf8(body.clone()).unwrap());
                        let get_split = get_data.split('&');
                        for get_elem in get_split {
                            let mut ele_split = get_elem.split('=').take(2);
                            let i1 = ele_split.next().unwrap_or_default();
                            let i2 = ele_split.next().unwrap_or_default();
                            let s = urlencoding::decode(i2).unwrap().into_owned().to_string();
                            get_map.insert(i1.to_owned(), s);
                        }
                    }
                }
            }
            get_map
        };

        html.head(|h| h.title(|t| t.text("CA Builder")));

        let step = post_map
            .get("step")
            .map(|a| a.parse::<usize>().ok())
            .flatten()
            .unwrap_or(0);
        let Some(step) = BuildStep::from_repr(step) else {
            return cgi_security::html_response(500, "Invalid step");
        };
        let step_number = step as usize;

        // The address this run belongs to. Sessions and lockouts are keyed on it, so behind a
        // proxy all clients share one, which is another reason this endpoint stays off until
        // an operator deliberately enables it.
        let source = request
            .headers()
            .get("x-cgi-remote-addr")
            .and_then(|v| v.to_str().ok())
            .unwrap_or("unknown")
            .to_owned();

        let store = match cgi_security::Store::open() {
            Ok(store) => store,
            Err(e) => return cgi_security::refusal(&e),
        };
        // A cgi program only exists while it is serving a request, so abandoned sessions are
        // swept on the way past the door rather than by a timer of their own.
        store.purge();

        // The wizard state used to ride along in a hidden form field, which handed the
        // hardware security module pins to the browser at every step and let the client edit
        // them. It now lives in a session file that the client only gets to name.
        let mut session: Option<cgi_security::Session> = None;
        let mut cookie = None;
        let mut fresh = false;
        match request
            .headers()
            .get("cookie")
            .and_then(|v| v.to_str().ok())
            .and_then(|v| cgi_security::parse_cookie(v, cgi_security::SESSION_COOKIE))
        {
            Some(id) => match store.load(&source).filter(|s| s.id == id) {
                Some(existing) => session = Some(existing),
                // It expired, or it belongs to a different address.
                None => return cgi_security::refusal(&cgi_security::Refusal::NoSession),
            },
            None => {
                // The landing page renders an empty form and changes nothing, so it asks for
                // nothing. The first request that does change something must carry the
                // bootstrap token, which only someone with root on this machine can read.
                if step != BuildStep::Beginning {
                    if let Err(e) = store.check_lockout(&source) {
                        return cgi_security::refusal(&e);
                    }
                    let authority = match cgi_security::Authority::load() {
                        Ok(authority) => authority,
                        Err(e) => return cgi_security::refusal(&e),
                    };
                    let presented = take_secret(&mut post_map, cgi_security::AUTHORITY_FIELD);
                    if !authority.check(presented.as_ref().map(|p| p.as_str())) {
                        store.note_failure(&source);
                        service::log::warn!(
                            "Refused configuration attempt from {source}: bad bootstrap token"
                        );
                        return cgi_security::refusal(&cgi_security::Refusal::Unauthorized);
                    }
                    store.clear_failures(&source);
                    match store.begin(&source) {
                        Ok(new) => {
                            cookie = Some(cgi_security::session_cookie(&new.id));
                            service::log::info!("Configuration session started for {source}");
                            session = Some(new);
                            fresh = true;
                        }
                        Err(e) => return cgi_security::refusal(&e),
                    }
                }
            }
        }

        // Anything continuing a session has to carry the value that session was issued with,
        // so no other page can drive the wizard on the operator's behalf. The landing page is
        // exempt because it collects nothing and changes nothing, which lets an operator with
        // a session already open simply reload it.
        if !fresh && step != BuildStep::Beginning {
            if let Some(existing) = &session {
                if !existing.check_csrf(post_map.get(cgi_security::CSRF_FIELD).map(String::as_str))
                {
                    return cgi_security::refusal(&cgi_security::Refusal::BadCsrf);
                }
            }
        }

        let csrf = session.as_ref().map(|s| s.csrf.clone()).unwrap_or_default();

        // Corrupt session state is an error rather than a quiet reset, which is what any
        // client used to be able to force by submitting an undecodable blob.
        let mut toml: MainConfigurationAnswers = match &session {
            Some(existing) if !existing.answers.is_empty() => {
                match toml::from_str(&existing.answers) {
                    Ok(answers) => answers,
                    Err(e) => {
                        store.end(&source);
                        service::log::error!("Configuration session state is unusable: {e}");
                        return cgi_security::html_response(
                            500,
                            "The configuration session is damaged, start again",
                        );
                    }
                }
            }
            _ => MainConfigurationAnswers::default(),
        };

        // The tpm2 master secret is deliberately not held here. It used to be read back out
        // of the session, which meant writing it to disk in the clear for the length of the
        // run; it is asked for again on the page immediately before the sealing instead, so
        // it only ever exists inside one request.
        match step {
            BuildStep::Beginning => {
                html.body(|b| {
                    b.text(format!(
                        concat!(
                            "This tool produces the key that protects a certificate authority. ",
                            "It only runs over https, and it needs the bootstrap token held in ",
                            "{}."
                        ),
                        cgi_security::DEFAULT_AUTHORITY_FILE
                    ));
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::GetSecurityModuleType as usize))
                        });
                        f.text("Name of CA");
                        f.line_break(|a| a);
                        f.input(|i| i.name("name"));
                        f.line_break(|a| a);
                        f.text("Bootstrap token");
                        f.line_break(|a| a);
                        f.input(|i| i.name(cgi_security::AUTHORITY_FIELD).type_("password"));
                        f.line_break(|a| a);
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("Start"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::GetSecurityModuleType => {
                let Some(p) = post_map.get("name") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                toml.pki = ca::PkiConfigurationEnumAnswers::Ca {
                    pki_name: p.clone(),
                    config: Box::new(StandaloneCaConfigurationAnswers::default()),
                };

                html.body(|b| {
                    b.text("Select the security module type");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden").name("step").value(format!(
                                "{}",
                                BuildStep::GetHardwareSecurityOptions as usize
                            ))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("Hardware"))
                    });
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden").name("step").value(format!(
                                "{}",
                                BuildStep::GetSoftwareSecurityOptions as usize
                            ))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("Software"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::GetSoftwareSecurityOptions => {
                html.body(|b| {
                    b.text("Select the security module options");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden").name("step").value(format!(
                                "{}",
                                BuildStep::ApplySoftwareSecurityOptions as usize
                            ))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.text("Path for software security module files");
                        f.line_break(|a| a);
                        f.input(|i| i.name("hsm_path"));
                        f.line_break(|a| a);
                        f.button(|b| b.type_("submit").text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::GetHardwareSecurityOptions => {
                html.body(|b| {
                    b.text("Select the security module options");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden").name("step").value(format!(
                                "{}",
                                BuildStep::ApplyHardwareSecurityOptions as usize
                            ))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.text("Path override for hardware security module library");
                        f.line_break(|a| a);
                        f.input(|i| i.name("hsm_path"));
                        f.line_break(|a| a);
                        f.text("HSM pin");
                        f.line_break(|a| a);
                        f.input(|i| i.type_("password").name("hsm_pin"));
                        f.line_break(|a| a);
                        f.input(|i| i.type_("password").name("hsm_pin2"));
                        f.line_break(|a| a);
                        f.text("Slot for hardware security module");
                        f.line_break(|a| a);
                        f.input(|i| i.name("hsm_slot").type_("number"));
                        f.line_break(|a| a);
                        f.button(|b| b.type_("submit").text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplySoftwareSecurityOptions => {
                let Some(hsm_path) = post_map.get("hsm_path") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    let h =
                        SecurityModuleConfiguration::Software(std::path::PathBuf::from(hsm_path));
                    config.security_module = h;
                    html.body(|b| {
                        b.text("Applied software security module settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetPublicNames as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::ApplyHardwareSecurityOptions => {
                // The pins are taken out of the map before anything borrows it, so that they
                // can be erased rather than left behind for the rest of the request.
                let Some(hsm_pin) = take_secret(&mut post_map, "hsm_pin") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(hsm_pin2) = take_secret(&mut post_map, "hsm_pin2") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(hsm_path) = post_map.get("hsm_path") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(hsm_slot) = post_map.get("hsm_slot") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let hsm_slot = if !hsm_slot.is_empty() {
                    let Ok(hsm_slot) = hsm_slot.parse::<usize>() else {
                        return cgi_security::html_response(500, "Invalid hsm_slot");
                    };
                    Some(hsm_slot)
                } else {
                    None
                };
                if hsm_pin != hsm_pin2 {
                    html.body(|b| {
                        b.text("Hardware security module pins don't match");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetSecurityModuleType as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Try again"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                } else {
                    if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki
                    {
                        let h = SecurityModuleConfiguration::Hardware {
                            hsm_path_override: if !hsm_path.is_empty() {
                                Some(std::path::PathBuf::from(hsm_path))
                            } else {
                                None
                            },
                            hsm_pin: SecretString::new(hsm_pin.to_string()),
                            hsm_pin2: SecretString::new(hsm_pin2.to_string()),
                            hsm_slot,
                        };
                        config.security_module = h;
                        html.body(|b| {
                            b.text("Applied hardware security module settings");
                            b.line_break(|lb| lb);
                            b.form(|f| {
                                f.method("POST");
                                f.input(|i| {
                                    i.type_("hidden")
                                        .name("step")
                                        .value(format!("{}", BuildStep::GetPublicNames as usize))
                                });
                                f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                                f.button(|b| b.type_("submit").text("Next"))
                            });
                            b.line_break(|lb| lb);
                            b
                        });
                    }
                }
            }
            BuildStep::GetPublicNames => {
                html.body(|b| {
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyPublicNames as usize))
                        });
                        f.text("Public Names of CA (like example.com/asdf)");
                        f.line_break(|a| a);
                        f.text_area(|i| i.name("names"));
                        f.line_break(|a| a);
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyPublicNames => {
                let Some(names) = post_map.get("names") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let names = names
                    .lines()
                    .map(|a| ca::ComplexName::from_str(a))
                    .filter(|a| a.is_ok())
                    .map(|a| a.unwrap())
                    .collect();
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    config.public_names = names;
                    html.body(|b| {
                        b.text("Applied public names");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetDatabaseConfig as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                } else {
                    // The answers were read back from our own session file, so arriving here
                    // means the run was started some other way. The state is deliberately not
                    // echoed: it holds pins and passwords.
                    store.end(&source);
                    service::log::error!("Configuration session is not for a standalone ca");
                    return cgi_security::html_response(
                        500,
                        "This tool only builds a standalone certificate authority, start again",
                    );
                }
            }
            BuildStep::GetDatabaseConfig => {
                html.body(|b| {
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyDatabaseConfig as usize))
                        });
                        f.text("Database username");
                        f.line_break(|a| a);
                        f.input(|i| i.name("db_username"));
                        f.line_break(|a| a);
                        f.text("Database password");
                        f.line_break(|a| a);
                        f.input(|i| i.name("db_password").type_("password"));
                        f.line_break(|a| a);
                        f.text("Database name");
                        f.line_break(|a| a);
                        f.input(|i| i.name("db_name"));
                        f.line_break(|a| a);
                        f.text("Database url");
                        f.line_break(|a| a);
                        f.input(|i| i.name("db_url"));
                        f.line_break(|a| a);
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyDatabaseConfig => {
                let Some(db_password) = take_secret(&mut post_map, "db_password") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(db_username) = post_map.get("db_username") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(db_name) = post_map.get("db_name") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(db_url) = post_map.get("db_url") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    config.database = Some(DatabaseSettings {
                        username: db_username.clone(),
                        password: userprompt::Password2::new(db_password.to_string()),
                        name: db_name.clone(),
                        url: db_url.clone(),
                    });
                    html.body(|b| {
                        b.text("Applied database settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetProxyConfig as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetProxyConfig => {
                html.body(|b| {
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyProxyConfig as usize))
                        });
                        f.text("Proxy: http port (blank if not applicable)");
                        f.line_break(|a| a);
                        f.input(|i| i.name("proxy_http"));
                        f.line_break(|a| a);
                        f.text("Proxy: https port (blank if not applicable)");
                        f.line_break(|a| a);
                        f.input(|i| i.name("proxy_https"));
                        f.line_break(|a| a);
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyProxyConfig => {
                let Some(http) = post_map.get("proxy_http") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(https) = post_map.get("proxy_https") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let http = if !http.is_empty() {
                    let Ok(v) = http.parse::<u16>() else {
                        return cgi_security::html_response(500, "Invalid http port");
                    };
                    Some(v)
                } else {
                    None
                };
                let https = if !https.is_empty() {
                    let Ok(v) = https.parse::<u16>() else {
                        return cgi_security::html_response(500, "Invalid https port");
                    };
                    Some(v)
                } else {
                    None
                };
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    if http.is_some() || https.is_some() {
                        config.proxy_config = Some(ProxyConfig {
                            http_port: http,
                            https_port: https,
                        });
                    }
                    #[cfg(feature = "tpm2")]
                    html.body(|b| {
                        b.text("Applied proxy settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetTpm2Config as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                    #[cfg(not(feature = "tpm2"))]
                    html.body(|b| {
                        b.text("Applied proxy settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetSigningMethod as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetTpm2Config => {
                html.body(|b| {
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyTpm2Config as usize))
                        });
                        f.text("TPM2 configuration");
                        f.line_break(|a| a);
                        f.text("TPM Required?");
                        f.line_break(|a| a);
                        f.input(|i| i.name("tpm2_required").type_("checkbox"));
                        f.line_break(|a| a);
                        f.text(concat!(
                            "The master secret that binds the sealed key to something besides \
                             the hardware is asked for on the last page, immediately before the \
                             configuration is produced, so that it is never stored."
                        ));
                        f.line_break(|a| a);
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyTpm2Config => {
                #[cfg(feature = "tpm2")]
                let tpm2_required = post_map
                    .get("tpm2_required")
                    .map(|a| a.to_string())
                    .unwrap_or("off".to_string());
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    #[cfg(feature = "tpm2")]
                    {
                        config.tpm2_required = match tpm2_required.as_str() {
                            "on" => true,
                            _ => false,
                        };
                    }
                    html.body(|b| {
                        b.text("Applied tpm2 settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetSigningMethod as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetSigningMethod => {
                html.body(|b| {
                    b.text("Select the signing method");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::GetHttpsSigning as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.text("HTTPS"))
                    });
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::GetSshSigning as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b: &mut html::forms::builders::ButtonBuilder| b.text("SSH"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::GetHttpsSigning => {
                html.body(|b| {
                    b.text("Select the HTTPS signing method");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyHttpsSigningMethod as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.input(|i| i.type_("hidden").name("method").value("RsaSha256"));
                        f.button(|b| b.text("RsaSha256"))
                    });
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyHttpsSigningMethod as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.input(|i| i.type_("hidden").name("method").value("EcdsaSha384"));
                        f.button(|b| b.text("EcdsaSha384"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyHttpsSigningMethod => {
                let Some(method) = post_map.get("method") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    match method.as_str() {
                        "RsaSha256" => {
                            config.sign_method =
                                CertificateSigningMethod::Https(HttpsSigningMethod::RsaSha256);
                        }
                        "EcdsaSha384" => {
                            config.sign_method =
                                CertificateSigningMethod::Https(HttpsSigningMethod::EcdsaSha384);
                        }
                        _ => {
                            return cgi_security::html_response(500, "Invalid signing method");
                        }
                    }
                    html.body(|b| {
                        b.text("Applied https signing method settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetCertStoragePath as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetSshSigning => {
                html.body(|b| {
                    b.text("Select the SSH signing method");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplySshSigningMethod as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.input(|i| i.type_("hidden").name("method").value("Rsa"));
                        f.button(|b| b.text("Rsa"))
                    });
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplySshSigningMethod as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.input(|i| i.type_("hidden").name("method").value("Ed25519"));
                        f.button(|b| b.text("Ed25519"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplySshSigningMethod => {
                let Some(method) = post_map.get("method") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    match method.as_str() {
                        "Rsa" => {
                            config.sign_method =
                                CertificateSigningMethod::Ssh(SshSigningMethod::Rsa);
                        }
                        "Ed25519" => {
                            config.sign_method =
                                CertificateSigningMethod::Ssh(SshSigningMethod::Ed25519);
                        }
                        _ => {
                            return cgi_security::html_response(500, "Invalid signing method");
                        }
                    }
                    html.body(|b: &mut html::root::builders::BodyBuilder| {
                        b.text("Applied ssh signing method settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetCertStoragePath as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetCertStoragePath => {
                html.body(|b| {
                    b.text("Select the path for certificates");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyCertStoragePath as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.text("Path for generated certificates");
                        f.line_break(|a| a);
                        f.input(|i| i.name("cert_path"));
                        f.line_break(|a| a);
                        f.button(|b| b.type_("submit").text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyCertStoragePath => {
                let Some(cert_path) = post_map.get("cert_path") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    config.path = CaCertificateStorageBuilderAnswers::from_wizard(
                        std::path::PathBuf::from(cert_path),
                        config.database.as_ref(),
                    );
                    html.body(|b: &mut html::root::builders::BodyBuilder| {
                        b.text("Applied certificate path settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetAdminType as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetAdminType => {
                html.body(|b| {
                    b.text("Configure the admin certificate type");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::GetExternalAdminCsr as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.type_("submit").text("External"))
                    });
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::GetSoftAdminCsr as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.type_("submit").text("Soft Internal"))
                    });
                    b
                });
            }
            BuildStep::GetExternalAdminCsr => {
                html.body(|b| {
                    b.text("Configure the external admin certificate");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyExternalAdminCsr as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.button(|b| b.type_("submit").text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyExternalAdminCsr => {
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    config.admin_cert = CertificateTypeAnswers::External;
                    html.body(|b: &mut html::root::builders::BodyBuilder| {
                        b.text("Applied external admin certificate settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetRemainingOptions as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetSoftAdminCsr => {
                html.body(|b| {
                    b.text("Configure the admin certificate options");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplySoftAdminCsr as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.text("Admin access password - used to access the admin certificate");
                        f.line_break(|a| a);
                        f.input(|i| i.name("admin_access_password").type_("password"));
                        f.line_break(|a| a);
                        f.text("Admin access password again");
                        f.line_break(|a| a);
                        f.input(|i| i.name("admin_access_password2").type_("password"));
                        f.line_break(|a| a);
                        f.text("Admin password");
                        f.line_break(|a| a);
                        f.input(|i| i.name("admin_password").type_("password"));
                        f.line_break(|a| a);
                        f.text("Admin password again");
                        f.line_break(|a| a);
                        f.input(|i| i.name("admin_password2").type_("password"));
                        f.line_break(|a| a);
                        f.button(|b| b.type_("submit").text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplySoftAdminCsr => {
                let Some(admin_access_password) =
                    take_secret(&mut post_map, "admin_access_password")
                else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(admin_access_password2) =
                    take_secret(&mut post_map, "admin_access_password2")
                else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(admin_password) = take_secret(&mut post_map, "admin_password") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(admin_password2) = take_secret(&mut post_map, "admin_password2") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                if admin_access_password != admin_access_password2 {
                    return cgi_security::html_response(500, "Admin access passwords do not match");
                }
                if admin_password != admin_password2 {
                    return cgi_security::html_response(500, "Admin passwords do not match");
                }
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    config.admin_access_password =
                        userprompt::Password2::new(admin_access_password.to_string());
                    config.admin_cert = CertificateTypeAnswers::Soft {
                        password: userprompt::Password2::new(admin_password.to_string()),
                    };
                    html.body(|b: &mut html::root::builders::BodyBuilder| {
                        b.text("Applied soft admin certificate settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::GetRemainingOptions as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Next"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            BuildStep::GetRemainingOptions => {
                html.body(|b| {
                    b.text("Configure the authority");
                    b.line_break(|lb| lb);
                    b.form(|f| {
                        f.method("POST");
                        f.input(|i| {
                            i.type_("hidden")
                                .name("step")
                                .value(format!("{}", BuildStep::ApplyRemainingOptions as usize))
                        });
                        f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                        f.text("Common Name");
                        f.line_break(|a| a);
                        f.input(|i| i.name("common_name"));
                        f.line_break(|a| a);
                        f.text("Length in days");
                        f.line_break(|a| a);
                        f.input(|i| i.name("length_days"));
                        f.line_break(|a| a);
                        f.text("Maximum chain length");
                        f.line_break(|a| a);
                        f.input(|i| i.name("max_chain_length"));
                        f.line_break(|a| a);
                        f.text("Admin access password - used to access the admin certificate");
                        f.line_break(|a| a);
                        f.input(|i| i.name("admin_access_password").type_("password"));
                        f.line_break(|a| a);
                        f.text("Admin access password again");
                        f.line_break(|a| a);
                        f.input(|i| i.name("admin_access_password2").type_("password"));
                        f.line_break(|a| a);
                        f.text("OCSP signature required?");
                        f.line_break(|a| a);
                        f.input(|i| i.name("ocsp_signature").type_("checkbox"));
                        f.line_break(|a| a);
                        f.button(|b| b.type_("submit").text("Next"))
                    });
                    b.line_break(|lb| lb);
                    b
                });
            }
            BuildStep::ApplyRemainingOptions => {
                let Some(common_name) = post_map.get("common_name") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Some(length_days) = post_map.get("length_days") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Ok(length_days) = length_days.parse::<u32>() else {
                    return cgi_security::html_response(500, "Invalid number of days");
                };
                let Some(max_chain_length) = post_map.get("max_chain_length") else {
                    return cgi_security::html_response(500, "Missing argument");
                };
                let Ok(max_chain_length) = max_chain_length.parse::<u8>() else {
                    return cgi_security::html_response(500, "Invalid maximum chain length");
                };
                let ocsp_signature = post_map
                    .get("ocsp_signature")
                    .map(|a| a.to_string())
                    .unwrap_or("off".to_string());
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &mut toml.pki {
                    config.common_name = common_name.clone();
                    config.days = length_days;
                    config.chain_length = max_chain_length;
                    config.ocsp_signature = match ocsp_signature.as_str() {
                        "on" => true,
                        _ => false,
                    };
                    html.body(|b: &mut html::root::builders::BodyBuilder| {
                        b.text("Applied remaining settings");
                        b.line_break(|lb| lb);
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::Confirm as usize))
                            });
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|b| b.type_("submit").text("Review"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
            // A sealed configuration key can only be unsealed by the hardware that sealed it,
            // and a bundle handed out by this tool can be moved to another machine, so the
            // operator is told which tpm the result is bound to before it exists.
            BuildStep::Confirm => {
                #[cfg(feature = "tpm2")]
                let (fingerprint, tcti_refusal) = match tpm2::tpm2_path() {
                    Ok(path) => (
                        match tpm2::Tpm2::open(path) {
                            Some(mut hardware) => hardware.fingerprint().ok(),
                            None => None,
                        },
                        None,
                    ),
                    // Naming the reason here beats reporting a refused tcti as though the
                    // machine simply had no tpm on it.
                    Err(e) => (None, Some(e.to_string())),
                };
                let mut done = false;
                if let ca::PkiConfigurationEnumAnswers::Ca { pki_name, config } = &toml.pki {
                    done = true;
                    html.body(|b| {
                        b.text("Check this before the configuration is produced:");
                        b.line_break(|lb| lb);
                        b.text(format!("Authority name: {}<br />\n", config.common_name));
                        b.text(format!("Pki instance: {pki_name}<br />\n"));
                        b.text(format!(
                            "Security module: {}<br />\n",
                            match &config.security_module {
                                SecurityModuleConfiguration::Hardware { .. } => {
                                    "hardware, pins already supplied"
                                }
                                SecurityModuleConfiguration::Software(_) => {
                                    "software, private keys stored under the chosen path"
                                }
                            }
                        ));
                        #[cfg(feature = "tpm2")]
                        match &fingerprint {
                            Some(f) => {
                                b.text(format!(
                                    "The configuration key will be sealed to: {f}<br />\n"
                                ));
                                b.text(concat!(
                                    "A sealed key does not open on any other machine. ",
                                    "Deploying these files elsewhere requires building the ",
                                    "configuration again on that machine.<br />\n"
                                ));
                            }
                            None => match &tcti_refusal {
                                Some(reason) => {
                                    b.text(format!(
                                        "The tpm2 hardware was refused: {reason}<br />\n"
                                    ));
                                }
                                None => {
                                    b.text(
                                        "No usable tpm2 was found, so the configuration will be \
                                            protected by a software key unless it demands hardware.\
                                            <br />\n",
                                    );
                                }
                            },
                        }
                        b.text(
                            "The result is a download containing the encrypted configuration \
                                and the file that unlocks it. Save it somewhere private and \
                                delete it once installed.<br />\n",
                        );
                        b.form(|f| {
                            f.method("POST");
                            f.input(|i| {
                                i.type_("hidden")
                                    .name("step")
                                    .value(format!("{}", BuildStep::Finalize as usize))
                            });
                            #[cfg(feature = "tpm2")]
                            if fingerprint.is_some() {
                                // Asked for on the page that leads directly into the sealing, so
                                // that the secret never has to be written down anywhere between
                                // two requests.
                                f.text(concat!(
                                    "Master secret. The sealed key needs it at every start, and \
                                     without it any account that can reach the tpm can recover \
                                     the key that protects this authority. Leave it blank only \
                                     on a machine whose tpm no other account can use."
                                ));
                                f.line_break(|a| a);
                                f.input(|i| i.name(cgi_security::MASTER_FIELD).type_("password"));
                                f.line_break(|a| a);
                            }
                            f.input(|i| i.type_("hidden").name("csrf").value(csrf.clone()));
                            f.button(|btn| btn.type_("submit").text("Produce configuration"))
                        });
                        b.line_break(|lb| lb);
                        b
                    });
                }
                if !done {
                    store.end(&source);
                    return cgi_security::html_response(
                        500,
                        "The configuration session is incomplete, start again",
                    );
                }
            }
            BuildStep::Finalize => {
                let main_config = MainConfiguration::provide_answers(&toml);
                let config_data = toml::to_string(&main_config).unwrap();
                #[cfg(feature = "tpm2")]
                let (pw, econfig, sealed_key, master_salt) = {
                    // Probing separates "this machine has no tpm" from "this machine has a tpm
                    // that refused", because the second case must not fall through to writing
                    // the configuration key in the clear. This binary answers a web request, so
                    // it reports a failure rather than panicking the process.
                    let (mut tpm2, tpm2_probe_error) = match tpm2::tpm2_path() {
                        Ok(node) => match tpm2::Tpm2::probe(node) {
                            Ok(t) => (t, None),
                            Err(e) => (None, Some(e)),
                        },
                        // A tcti that was refused is a device that cannot be used, from the
                        // operator's point of view, and is reported with the reason below.
                        Err(e) => (None, Some(e)),
                    };
                    let (pw, econfig, sealed_key, master_salt) = if let Some(tpm2) = &mut tpm2 {
                        let password2: [u8; 32] = rand::random();

                        let protected_password = tpm2::Password::build(
                            &password2,
                            std::num::NonZeroU32::new(2048).unwrap(),
                        );

                        let password_combined = protected_password.password();

                        let econfig: Vec<u8> = tpm2::encrypt(
                            config_data.as_bytes(),
                            password_combined,
                            &main_config::config_file_name("default"),
                        );

                        let epdata = protected_password.data();
                        // The master secret comes from the page immediately before this one, so
                        // it lives for the length of one request: it is not written into the
                        // session file, and it is not read out of the web server's environment,
                        // where every other process sharing this uid could see it.
                        let supplied = take_secret(&mut post_map, cgi_security::MASTER_FIELD)
                            .filter(|s| !s.is_empty())
                            .map(|s| zeroize::Zeroizing::new(s.as_bytes().to_vec()));
                        let binding = match main_config::master_binding_for_seal(supplied) {
                            Ok(binding) => binding,
                            Err(reason) => {
                                return cgi_security::html_response(500, &reason);
                            }
                        };
                        let auth = match &binding {
                            Some(b) => Some(
                                tpm2::master_auth("default", &b.salt, &b.secret)
                                    .expect("Failed to derive the tpm2 authorization value"),
                            ),
                            None => None,
                        };
                        let blob = match tpm2.seal(&epdata, auth.as_ref()) {
                            Ok(b) => b,
                            Err(e) => {
                                return cgi_security::html_response(
                                    500,
                                    &format!("Failed to seal key: {e}"),
                                )
                            }
                        };
                        let protected_key = tpm2::ProtectedKey::new(blob, auth.is_some());
                        (
                            Vec::new(),
                            econfig,
                            Some(protected_key.data()),
                            // The loader needs the salt to stretch the secret the same way, so it
                            // travels with the sealed key in the download.
                            binding.map(|b| b.salt.to_vec()),
                        )
                    } else {
                        if let Some(e) = &tpm2_probe_error {
                            service::log::error!("TPM2 unusable: {e}");
                            return cgi_security::html_response(
                                500,
                                &format!(
                                    "The tpm2 hardware could not be used, and writing an unprotected \
                                     configuration key instead is not something this tool will do \
                                     quietly. Repair the device or point RUST_IOT_TPM2_TCTI at the \
                                     right tcti. The reason was: {e}"
                                ),
                            );
                        }
                        service::log::error!("TPM2 NOT DETECTED!!!");
                        if main_config.tpm2_required() {
                            return cgi_security::html_response(
                                500,
                                "TPM2 not detected and i was told to require it",
                            );
                        }
                        let (pw, config_encrypted) =
                            main_config::do_encryption_without_tpm2(config_data, "default").await;
                        (pw.as_bytes().to_vec(), config_encrypted, None, None)
                    };

                    (pw, econfig, sealed_key, master_salt)
                };
                #[cfg(not(feature = "tpm2"))]
                let (pw, econfig, sealed_key, master_salt): (
                    Vec<u8>,
                    Vec<u8>,
                    Option<Vec<u8>>,
                    Option<Vec<u8>>,
                ) = {
                    let (pw, config_encrypted) =
                        main_config::do_encryption_without_tpm2(config_data, "default").await;
                    (pw.as_bytes().to_vec(), config_encrypted, None, None)
                };
                use std::io::Write;
                let mut zip_contents2 = Vec::new();
                let mut zip_contents = std::io::Cursor::new(&mut zip_contents2);
                let mut zip = zip::ZipWriter::new(&mut zip_contents);
                // The sealed key and the plaintext credentials are two different things,
                // the loader looks for each under its own name.
                if let Some(sealed_key) = &sealed_key {
                    zip.start_file(
                        "default-password.bin",
                        zip::write::SimpleFileOptions::default()
                            .compression_method(zip::CompressionMethod::Stored)
                            .unix_permissions(0o600),
                    );
                    zip.write_all(sealed_key);
                    // Without this the sealed key cannot be opened at all, because the master
                    // secret is stretched with it. It is not a secret, but the download is the
                    // only place the operator gets it from.
                    if let Some(salt) = &master_salt {
                        zip.start_file(
                            main_config::salt_file_name("default"),
                            zip::write::SimpleFileOptions::default()
                                .compression_method(zip::CompressionMethod::Stored)
                                .unix_permissions(0o600),
                        );
                        zip.write_all(salt);
                    }
                } else {
                    zip.start_file(
                        "default-credentials.bin",
                        zip::write::SimpleFileOptions::default()
                            .compression_method(zip::CompressionMethod::Stored)
                            .unix_permissions(0o600),
                    );
                    zip.write_all(&pw);
                }
                zip.start_file(
                    "config.bin",
                    zip::write::SimpleFileOptions::default()
                        .compression_method(zip::CompressionMethod::Stored)
                        .unix_permissions(0o600),
                );
                zip.write_all(&econfig);
                // The run is over, so the collected pins and passwords go with it.
                store.end(&source);
                service::log::info!("Configuration produced for {source}");
                if let Ok(a) = zip.finish() {
                    return cgi_security::zip_response(zip_contents2);
                } else {
                    html.body(|b: &mut html::root::builders::BodyBuilder| {
                        b.text("FAILED creating settings");
                        b.line_break(|lb| lb);
                        b
                    });
                }
            }
        }
        // Store what this step collected before the response leaves, so the next request can
        // read it back from the server instead of out of the browser.
        if let Some(session) = &mut session {
            session.step = step_number;
            match toml::to_string(&toml) {
                Ok(answers) => session.answers = answers,
                Err(e) => {
                    store.end(&source);
                    service::log::error!("Failed to serialize the configuration: {e}");
                    return cgi_security::html_response(
                        500,
                        "The configuration could not be stored, start again",
                    );
                }
            }
            // The master secret is never stored with the session. It is asked for again on the
            // page that leads into the sealing, so the only copy of it lives in one request.
            if let Err(e) = store.save(session) {
                return cgi_security::refusal(&e);
            }
        }
        let html = html.build();
        cgi_security::with_cookie(
            cgi_security::html_response(200, html.to_string()),
            cookie.as_ref(),
        )
    }

    // The published `cgi` crate only drives a synchronous request handler, so the runtime is
    // built here and entered from the closure below. A cgi process exists to serve exactly one
    // request, so blocking on it gives up nothing the fork's `handle_async` provided. The
    // multi threaded runtime is the one `#[tokio::main]` used.
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .expect("Failed to start the async runtime");

    cgi::handle(|request| runtime.block_on(handle_request(request)))
}
