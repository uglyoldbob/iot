#![deny(missing_docs)]
#![deny(clippy::missing_docs_in_private_items)]
#![warn(unused_extern_crates)]
#![allow(unused)]

//! This binary is used to construct the elements necessary to operate an iot instance.

mod applets;
#[path = "ca/ca_common.rs"]
/// The ca module, with code used to construct a ca
mod ca;
mod hsm2;
mod main_config;
mod tpm2;
mod utility;

use main_config::MainConfiguration;

use clap::Parser;
use std::path::PathBuf;
use tokio::io::AsyncWriteExt;
use userprompt::Prompting;

use crate::main_config::MainConfigurationAnswers;

/// Sends a string over the ipc pipe, length and then string. Will not send empty strings.
fn send_string(s: &mut interprocess::local_socket::SendHalf, msg: String) {
    use std::io::Write;
    let c = msg.as_bytes();
    let length = c.len() as u32;
    let len = length.to_le_bytes();
    if length != 0 {
        s.write_all(&len).unwrap();
        s.write_all(c).unwrap();
    }
}

/// Arguments for creating an iot instance
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// The config path to override the default with
    #[arg(short, long)]
    config: Option<String>,

    /// A configuration file with the answers already filled out
    #[arg(short, long)]
    answers: Option<PathBuf>,

    /// The path answers should be saved to, if desired
    #[arg(short, long)]
    save_answers: Option<PathBuf>,

    /// An ipc communication method to use
    #[arg(long)]
    ipc: Option<String>,

    /// The name of the config being created
    #[arg(short, long)]
    name: Option<String>,

    /// The program should run for test mode
    #[arg(long, default_value_t = false)]
    test: bool,
}

/// Used to send log data back to an observing process
struct LocalLogging {
    /// The mutex for sending data back to the observing process
    s: std::sync::Mutex<interprocess::local_socket::SendHalf>,
}

impl LocalLogging {
    /// Create a new Self
    pub fn new(s: interprocess::local_socket::SendHalf) -> Self {
        Self {
            s: std::sync::Mutex::new(s),
        }
    }
}

impl service::log::Log for LocalLogging {
    fn enabled(&self, _metadata: &service::log::Metadata) -> bool {
        true
    }

    fn log(&self, record: &service::log::Record) {
        let m = format!("{} - {}", record.level(), record.args());
        println!("Trying to log {}", m);
        let mut s = self.s.lock().unwrap();
        send_string(&mut s, m);
    }

    fn flush(&self) {
        let mut s = self.s.lock().unwrap();
        use std::io::Write;
        let _ = s.flush();
    }
}

/// Save an extended configuration object to file, encrypting it with the same key that
/// protects the main configuration.
/// # Arguments
/// * object - The object to save, first converted to toml
/// * new_config - The path of the extended configuration file to create
/// * config_key - The key the configuration is encrypted with
/// * options - How the file permissions get set after the file is created
async fn save_extended_config<T: serde::ser::Serialize>(
    object: &T,
    new_config: &std::path::PathBuf,
    config_key: &[u8],
    options: &Option<crate::ca::OwnerOptions>,
) {
    let config_data = toml::to_string(object).unwrap();
    // The file name is bound into the ciphertext, so this configuration cannot be renamed
    // or swapped with another extended configuration.
    let file_name = main_config::config_aad_name(new_config);
    let edata = tpm2::encrypt(config_data.as_bytes(), config_key, &file_name);
    let mut f = utility::create_private_file(new_config)
        .await
        .unwrap_or_else(|e| {
            panic!(
                "{}",
                utility::private_file_error(
                    new_config,
                    &e,
                    "Extended configuration file already exists"
                )
            )
        });
    f.write_all(&edata)
        .await
        .expect("Failed to write encrypted configuration file");
    if let Some(options) = &options {
        options
            .set_owner(new_config, 0o600)
            .expect("Failed to set file owner and permissions");
    }
}

/// Save the plaintext configuration key to file.
///
/// This is only used when no tpm2 hardware protects the key, so the file is created
/// private from the moment it exists.
/// # Arguments
/// * config_path - The path for all of the config files
/// * name - The name of this configuration
/// * key - The key to store
/// * options - How the file permissions get set after the file is created
async fn save_credentials(
    config_path: &std::path::PathBuf,
    name: &str,
    key: &[u8],
    options: &Option<crate::ca::OwnerOptions>,
) {
    let p = config_path.join(format!("{name}-credentials.bin"));
    let mut fpw = utility::create_private_file(&p).await.unwrap_or_else(|e| {
        panic!(
            "{}",
            utility::private_file_error(&p, &e, "Credentials file already exists")
        )
    });
    fpw.write_all(key)
        .await
        .expect("Failed to write credentials");
    if let Some(options) = &options {
        options
            .set_owner(&p, 0o400)
            .expect("Failed to set file owner and permissions");
    }
}

/// The main entry function for the construct program
#[tokio::main]
pub async fn main() {
    let args = Args::parse();

    if args.ipc.is_none() {
        simple_logger::SimpleLogger::new().init().unwrap();
    }

    let config_path = if let Some(p) = args.config {
        std::path::PathBuf::from(p)
    } else {
        crate::main_config::default_config_path()
    };
    let config_path = std::fs::canonicalize(&config_path).unwrap();

    let name = args.name.unwrap_or("default".to_string());

    if let Some(pb) = &args.save_answers {
        if pb.exists() {
            panic!("Answers file already exists")
        }
    }

    tokio::fs::create_dir_all(&config_path).await.unwrap();

    // Probing distinguishes a machine with no tpm from a machine whose tpm refused to be
    // used. The second case must not end up on the plaintext fallback path, so the reason is
    // kept and re-checked where the fallback happens.
    #[cfg(feature = "tpm2")]
    let (mut tpm2, tpm2_probe_error) = match tpm2::tpm2_path() {
        // A tcti that was named explicitly and then refused, because it points at another
        // machine without the opt in or at something that is not a tpm at all, stops here.
        // Carrying on would reach the no-tpm path and write a configuration key protected
        // only by file permissions, which looks like a build the operator chose.
        Err(e) => panic!("{e}"),
        Ok(node) => match tpm2::Tpm2::probe(node) {
            Ok(t) => (t, None),
            Err(e) => {
                service::log::error!("TPM2 present but unusable: {e}");
                (None, Some(e))
            }
        },
    };

    {
        if hsm2::Hsm::check(None).is_err() {
            service::log::error!("HSM NOT DETECTED AT DEFAULT LOCATION!!!");
        } else {
            service::log::info!("HSM DETECTED AT DEFAULT LOCATION");
        }
    }

    #[cfg(feature = "tpm2")]
    {
        match (&tpm2, &tpm2_probe_error) {
            (Some(_), _) => service::log::info!("TPM2 DETECTED"),
            (None, Some(_)) => {
                service::log::error!("TPM2 PRESENT BUT UNUSABLE, see the message above")
            }
            (None, None) => service::log::error!("TPM2 NOT DETECTED!!!"),
        }
    }

    let answers: MainConfigurationAnswers;
    let mut config = if let Some(ipc) = &args.ipc {
        use interprocess::local_socket::ToFsName;
        let ipc_name = ipc
            .clone()
            .to_fs_name::<interprocess::local_socket::GenericFilePath>()
            .unwrap();
        let stream_local = <interprocess::local_socket::prelude::LocalSocketStream as interprocess::local_socket::traits::Stream>::connect(ipc_name.clone()).unwrap();
        answers = bincode::deserialize_from(&stream_local).unwrap();
        use interprocess::local_socket::traits::Stream;
        let s = stream_local.split().1;
        let ipc_log = LocalLogging::new(s);
        service::log::set_max_level(service::log::LevelFilter::Debug);
        service::log::set_boxed_logger(Box::new(ipc_log)).unwrap();

        MainConfiguration::provide_answers(&answers)
    } else if let Some(answers_path) = &args.answers {
        println!(
            "Expect to read answers from {}",
            answers_path.to_str().unwrap()
        );
        let answers_file = tokio::fs::read_to_string(answers_path)
            .await
            .expect("Expected some answers were specified");
        answers = toml::from_str(&answers_file).expect("Failed to parse configuration");
        MainConfiguration::provide_answers(&answers)
    } else {
        answers = MainConfigurationAnswers::prompt(None, None).unwrap();
        MainConfiguration::provide_answers(&answers)
    };

    let options = answers.build_owner_options();

    if let Some(pb) = &args.save_answers {
        println!("Saving answers to {}", pb.display());
        let answers = toml::to_string(&answers).unwrap();
        if pb.exists() {
            panic!("Answers file already exists")
        }
        // The answers hold the HSM SO PIN, the user PIN, the database password, the
        // service account password and the admin access password, all of which serialize
        // as cleartext. `File::create` leaves the file at the ambient umask (0644
        // normally), and the `set_owner` below only ran when a username was given and only
        // after the secret was already on disk, so the file is created private up front.
        let mut f = crate::utility::create_private_file(pb).await.unwrap();
        f.write_all(answers.as_bytes())
            .await
            .expect("Failed to write answers file");
        if let Some(options) = &options {
            options.set_owner(pb, 0o600);
        }
    }

    let mut exe = std::env::current_exe().unwrap();
    exe.pop();

    let mut service = service::Service::new(format!("rust-iot-{}", name));
    if !args.test {
        if service.exists() {
            panic!("Service already exists");
        }
    }

    if let Some(proxy) = config.pki.reverse_proxy(&config) {
        let proxy_name = PathBuf::from(format!("./reverse-proxy-{}.txt", &name));
        service::log::info!(
            "Saving reverse proxy information to {}",
            proxy_name.display()
        );
        let mut f2 = tokio::fs::File::create(&proxy_name)
            .await
            .expect("Failed to create reverse proxy file");
        f2.write_all(proxy.as_bytes())
            .await
            .expect("Failed to write reverse proxy file");
        if let Some(options) = &options {
            options.set_owner(&proxy_name, 0o644);
        }
    }

    {
        let softhsm_config = config_path.join("softhsm2.conf");
        let token_path = config_path.join("tokens");
        let _ = tokio::fs::create_dir(&token_path).await;
        let hsm_contents = format!(
            "directories.tokendir = {}\n
        objectstore.backend = file

# ERROR, WARNING, INFO, DEBUG
log.level = DEBUG

# If CKF_REMOVABLE_DEVICE flag should be set
slots.removable = false

# Enable and disable PKCS#11 mechanisms using slots.mechanisms.
slots.mechanisms = ALL

# If the library should reset the state on fork
library.reset_on_fork = false
",
            token_path.display()
        );
        let mut f3 = tokio::fs::File::create(&softhsm_config)
            .await
            .expect("Failed to create softhsm config");
        f3.write_all(hsm_contents.as_bytes())
            .await
            .expect("Failed to write softhsm config");
        if let Some(options) = &options {
            options.set_owner(&softhsm_config, 0o700);
        }

        let mut builder = tokio::fs::DirBuilder::new();
        builder.recursive(true);
        tokio::fs::DirBuilder::create(&builder, &token_path)
            .await
            .expect("Failed to create token directory");

        if let Some(options) = &options {
            options
                .set_owner(&token_path, 0o700)
                .expect("Failed to set file owner and permissions");
        }
    }

    let service_args = vec![
        format!("--name={}", name),
        format!("--config={}", config_path.display()),
    ];

    let mut service_config = answers.make_service_config(service_args, &name, exe.join("rust-iot"));
    let config_file = config_path.join(format!("{}-config.toml", name));

    if let Some(service_config) = &mut service_config {
        #[cfg(target_os = "linux")]
        {
            service_config.config_path.clone_from(&config_path);
        }
        #[cfg(target_family = "windows")]
        {
            service_config.display = format!("Rust Iot {} Service", name);
        }
    }

    if let Some(service_config) = &service_config {
        service::log::info!("Saving the configuration file");
        config.remove_relative_paths().await;
        match &config.pki {
            ca::PkiConfigurationEnum::AddedCa(ca) => {
                let ca: ca::CaConfiguration = ca.get_ca("", &config);
                ca.destroy_backend().await;
            }
            ca::PkiConfigurationEnum::Pki(pki) => {
                for (name, ca) in &pki.local_ca {
                    let ca = ca.get_ca(name, &config);
                    ca.destroy_backend().await;
                }
            }
            ca::PkiConfigurationEnum::Ca(ca) => {
                let ca = ca.get_ca(&config);
                ca.destroy_backend().await;
            }
        }

        let config_data = toml::to_string(&config).unwrap();
        // The key the configuration, and any extended configuration, is encrypted with.
        let mut config_key: Vec<u8> = Vec::new();
        let mut econfig: Vec<u8> = Vec::new();

        #[cfg(feature = "tpm2")]
        {
            if let Some(tpm2) = &mut tpm2 {
                let password2: [u8; 32] = rand::random();

                let protected_password =
                    tpm2::Password::build(&password2, std::num::NonZeroU32::new(2048).unwrap());

                config_key = protected_password.password().to_vec();

                econfig = tpm2::encrypt(
                    config_data.as_bytes(),
                    &config_key,
                    &main_config::config_file_name(&name),
                );

                let epdata = protected_password.data();
                // Bind the sealed configuration key to an operator supplied master secret.
                // Without it the tpm alone is enough to recover the key, which only protects
                // against the disk being copied and not against another account on this
                // machine that can talk to the tpm.
                let binding =
                    main_config::master_binding_for_seal(None).unwrap_or_else(|e| panic!("{e}"));
                let auth = match &binding {
                    Some(b) => Some(
                        tpm2::master_auth(&name, &b.salt, &b.secret)
                            .expect("Failed to derive the tpm2 authorization value"),
                    ),
                    None => None,
                };
                let blob = tpm2
                    .seal(&epdata, auth.as_ref())
                    .unwrap_or_else(|e| panic!("Failed to seal the configuration key: {e}"));
                let protected_key = tpm2::ProtectedKey::new(blob, auth.is_some());

                let p = config_path.join(format!("{}-password.bin", name));
                let mut f2 = utility::create_private_file(&p).await.unwrap_or_else(|e| {
                    panic!(
                        "{}",
                        utility::private_file_error(&p, &e, "Password file already exists")
                    )
                });
                f2.write_all(&protected_key.data())
                    .await
                    .expect("Failed to write protected password");
                if let Some(options) = &options {
                    options
                        .set_owner(&p, 0o400)
                        .expect("Failed to set file owner and permissions");
                }
                // The salt the authorization value was stretched with. It is not a secret and
                // the loader cannot derive the value without it, so it is written beside the
                // sealed key rather than inside it.
                if let Some(binding) = &binding {
                    let s = config_path.join(main_config::salt_file_name(&name));
                    let mut f3 = utility::create_private_file(&s).await.unwrap_or_else(|e| {
                        panic!(
                            "{}",
                            utility::private_file_error(&s, &e, "Salt file already exists")
                        )
                    });
                    f3.write_all(&binding.salt)
                        .await
                        .expect("Failed to write the tpm2 authorization salt");
                    if let Some(options) = &options {
                        options
                            .set_owner(&s, 0o400)
                            .expect("Failed to set file owner and permissions");
                    }
                }
            } else {
                // A tpm exists but could not be initialised. The fallback below writes the
                // configuration encryption key to disk in the clear, so reaching it because
                // of a hardware or driver fault would produce a configuration that looks like
                // a normal tpm protected build and is not one. Only the genuine absence of a
                // tpm may proceed to that path, and only with `tpm2_required` clear.
                if let Some(e) = &tpm2_probe_error {
                    panic!(
                        "A tpm2 device was found but could not be initialised: {e}\n\
                         Refusing to write a configuration key that would be protected only by\n\
                         file permissions. Repair the device, or point {} at the right tcti,\n\
                         or run this tool on the machine that is to host the authority.",
                        tpm2::TCTI_ENV_VAR
                    );
                }
                service::log::error!("TPM2 NOT DETECTED!!!");
                if config.tpm2_required() {
                    panic!(
                        "Cannot continue due to missing tpm2 support and I was told to require it"
                    );
                }
                let (pw, config_encrypted) =
                    main_config::do_encryption_without_tpm2(config_data.clone(), &name).await;
                config_key = pw.into_bytes();
                save_credentials(&config_path, &name, &config_key, &options).await;
                econfig = config_encrypted;
            }
        }
        #[cfg(not(feature = "tpm2"))]
        {
            let (pw, config_encrypted) =
                main_config::do_encryption_without_tpm2(config_data.clone(), &name).await;
            config_key = pw.into_bytes();
            save_credentials(&config_path, &name, &config_key, &options).await;
            econfig = config_encrypted;
        }

        let mut f = utility::create_private_file(&config_file)
            .await
            .unwrap_or_else(|e| {
                panic!(
                    "{}",
                    utility::private_file_error(
                        &config_file,
                        &e,
                        &format!(
                            "Configuration file {} already exists",
                            config_file.display()
                        )
                    )
                )
            });
        f.write_all(&econfig)
            .await
            .expect("Failed to write encrypted configuration file");
        if let Some(options) = &options {
            options
                .set_owner(&config_file, 0o400)
                .expect("Failed to set file owner and permissions");
        }

        if let Some(config) = answers.make_extended_config() {
            let mut i = 0;
            loop {
                let pb = config_path.join(format!("{name}-extra-config{i}.toml"));
                service::log::debug!("Checking for extra config {}", pb.display());
                if std::path::Path::exists(&pb) {
                    i += 1;
                } else {
                    break;
                }
            }
            let new_config = config_path.join(format!("{name}-extra-config{i}.toml"));
            service::log::debug!(
                "Creating extended configuration at {:?}",
                new_config.display()
            );
            save_extended_config(&config, &new_config, &config_key, &options).await;
        }
    }

    if !args.test {
        if let Some(service_config) = service_config {
            service.create_async(service_config).await.unwrap();
            #[cfg(target_os = "linux")]
            install_restart_dropin(&name);
            let _ = service.start();
        } else {
            // The unit is only built when a service account was named. Silence
            // here used to mean the operator was handed no service at all and
            // fell back to running the authority by hand - as root, which is
            // exactly what a dedicated account is meant to avoid.
            service::log::error!(
                "No service was installed for {name}: installing one requires a dedicated, \
                 unprivileged service account, and none was configured. Create that account, \
                 name it in the configuration, and run the construction again; do not fall \
                 back to running the authority as root."
            );
        }
    }
}

/// Give a newly installed unit its `Restart=` policy through a systemd drop-in.
///
/// The unit that the `service` crate writes carries no restart directive (its
/// `ServiceConfig` exposes no way to set one on linux), so a process that dies
/// stays dead. This program exits non-zero when a listener task ends, and
/// `Restart=on-failure` acts on that. A drop-in is used rather than editing the
/// generated unit so re-running construct and an operator's own `systemctl
/// edit` never fight over the main file; `rust-iot-destroy` removes it again.
#[cfg(target_os = "linux")]
fn install_restart_dropin(name: &str) {
    // The same probe the prompting code uses: no systemd, nothing to drop into.
    if !std::path::Path::new("/run/systemd/system").is_dir() {
        return;
    }
    let dir = std::path::PathBuf::from(format!("/etc/systemd/system/rust-iot-{name}.service.d"));
    let file = dir.join("restart.conf");
    match std::fs::create_dir_all(&dir)
        .and_then(|()| std::fs::write(&file, "[Service]\nRestart=on-failure\nRestartSec=5s\n"))
    {
        Ok(()) => {
            // `Service::reload` is private in the service crate, so the reload
            // that picks the drop-in up happens by hand. The service is started
            // by the caller immediately after this, and a failed reload only
            // means the policy waits for the next reload, so this warns rather
            // than aborts an otherwise complete installation.
            match std::process::Command::new("systemctl")
                .arg("daemon-reload")
                .status()
            {
                Ok(s) if s.success() => {}
                Ok(s) => service::log::warn!(
                    "systemctl daemon-reload after installing {} exited {s}; run it by hand \
                     or the restart policy will not apply until something else reloads",
                    file.display()
                ),
                Err(e) => service::log::warn!(
                    "could not run systemctl daemon-reload for {}: {e}",
                    file.display()
                ),
            }
        }
        Err(e) => service::log::warn!(
            "Failed to install the restart drop-in at {}: {e}",
            file.display()
        ),
    }
}
