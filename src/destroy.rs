#![deny(missing_docs)]
#![deny(clippy::missing_docs_in_private_items)]
#![warn(unused_extern_crates)]
#![allow(unused)]

//! This binary is used to destroy the elements necessary to operate an iot instance.

mod applets;
#[path = "ca/ca_common.rs"]
/// The ca module, with code used to destroy a ca
mod ca;
mod hsm2;
mod main_config;
mod tpm2;
mod utility;

pub use main_config::MainConfiguration;

use clap::Parser;
use std::io::Write;
use tokio::io::AsyncReadExt;
use userprompt::Prompting;

/// Arguments for creating an iot instance
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// The config path to override the default with
    #[arg(short, long)]
    config: Option<String>,

    /// The name of the config being deleted
    #[arg(short, long)]
    name: String,

    /// Definitely delete the configuration without asking
    #[arg(long, default_value_t = false)]
    delete: bool,

    /// Report everything that would be destroyed without touching anything
    #[arg(long, default_value_t = false)]
    dry_run: bool,

    /// Destroy without taking a database backup first
    ///
    /// Destroying deletes the database along with the sealed keys, and there is
    /// no way back without that dump. The default is therefore to refuse to
    /// destroy when the backup fails; this flag accepts the loss deliberately.
    #[arg(long, default_value_t = false)]
    skip_backup: bool,

    /// The program should run for test mode
    #[arg(long, default_value_t = false)]
    test: bool,
}

#[allow(clippy::too_many_lines)]
#[tokio::main]
async fn main() {
    let args = Args::parse();

    let config_path = if let Some(p) = args.config {
        std::path::PathBuf::from(p)
    } else {
        crate::main_config::default_config_path()
    };

    let name = args.name;

    if !args.delete && !args.dry_run {
        println!("Enter yes two times to delete the configuration");
        let p: userprompt::Password2 =
            userprompt::Password2::prompt(Some("Delete?"), None).unwrap();
        if p.as_str() != "yes" {
            return;
        }
    }

    let mut exe = std::env::current_exe().unwrap();
    exe.pop();

    println!(
        "The path for the iot instance config is {}",
        config_path.display()
    );
    tokio::fs::create_dir_all(&config_path).await.unwrap();

    let config_file = config_path.join(format!("{}-config.toml", name));

    let mut settings_con = Vec::new();
    let mut f = tokio::fs::File::open(&config_file).await.unwrap();
    f.read_to_end(&mut settings_con).await.unwrap();

    // Loading the configuration already handles both the tpm2 sealed key and the
    // plaintext credentials file, including refusing to silently downgrade.
    let mut password_combined: Option<zeroize::Zeroizing<Vec<u8>>> = None;
    let settings = MainConfiguration::load(
        config_path.clone(),
        &name,
        settings_con,
        &mut password_combined,
    )
    .await;

    // Everything this program is about to remove, assembled in one place so that
    // `--dry-run` says exactly what a real run would do.
    let mut targets: Vec<String> = Vec::new();
    if !args.test {
        let mut service = service::Service::new(format!("rust-iot-{}", name));
        if service.exists() {
            targets.push(format!("service rust-iot-{name} (stopped and deleted)"));
        }
        #[cfg(target_os = "linux")]
        {
            let dropin =
                std::path::PathBuf::from(format!("/etc/systemd/system/rust-iot-{name}.service.d"));
            if dropin.exists() {
                targets.push(format!("systemd restart drop-in {}", dropin.display()));
            }
        }
    }
    targets.push(format!("configuration {}", config_file.display()));
    for suffix in ["password.bin", "password.salt", "credentials.bin"] {
        let p = config_path.join(format!("{name}-{suffix}"));
        if p.exists() {
            targets.push(format!("secret material {}", p.display()));
        }
    }
    let proxy_name = std::path::PathBuf::from(format!("./reverse-proxy-{name}.txt"));
    if proxy_name.exists() {
        targets.push(format!("reverse proxy notes {}", proxy_name.display()));
    }
    match &settings.pki {
        ca::PkiConfigurationEnum::AddedCa(_) => {
            targets.push("the added certificate authority storage backend".to_string());
        }
        ca::PkiConfigurationEnum::Pki(pki) => {
            for (ca_name, _) in &pki.local_ca {
                targets.push(format!("certificate authority {ca_name} storage backend"));
            }
        }
        ca::PkiConfigurationEnum::Ca(_) => {
            targets.push("the certificate authority storage backend".to_string());
        }
    }
    println!("The following will be destroyed:");
    for target in &targets {
        println!("  - {target}");
    }
    if args.dry_run {
        println!("Dry run: nothing above was touched.");
        return;
    }

    // The dump happens before anything is stopped or deleted: it is only worth
    // having if it succeeds, and a destroyed authority cannot be backed up
    // afterwards. A backend stored nowhere has nothing to dump.
    if !args.skip_backup {
        let stamp = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        match &settings.pki {
            ca::PkiConfigurationEnum::AddedCa(ca) => {
                let cfg = ca.get_ca("dummy", &settings);
                let dest = config_path.join(format!("{name}-backup-{stamp}"));
                backup_authority(&cfg.path, "the added certificate authority", &dest).await;
            }
            ca::PkiConfigurationEnum::Pki(pki) => {
                for (ca_name, ca) in &pki.local_ca {
                    let cfg = ca.get_ca(ca_name, &settings);
                    let dest = config_path.join(format!("{name}-{ca_name}-backup-{stamp}"));
                    backup_authority(&cfg.path, ca_name, &dest).await;
                }
            }
            ca::PkiConfigurationEnum::Ca(ca) => {
                let cfg = ca.get_ca(&settings);
                let dest = config_path.join(format!("{name}-backup-{stamp}"));
                backup_authority(&cfg.path, "the certificate authority", &dest).await;
            }
        }
    }

    if !args.test {
        let mut service = service::Service::new(format!("rust-iot-{}", name));
        if service.exists() {
            if let Err(e) = service.stop() {
                println!("Failed to stop the service: {e:?}");
            }
            if let Err(e) = service.delete_async().await {
                println!("Failed to delete the service: {e:?}");
            }
        }
    }

    match &settings.pki {
        ca::PkiConfigurationEnum::AddedCa(ca) => {
            let ca = ca.get_ca("dummy", &settings);
            ca.destroy_backend().await;
        }
        ca::PkiConfigurationEnum::Pki(pki) => {
            pki.service.destroy();
            for (name, ca) in &pki.local_ca {
                let ca = ca.get_ca(name, &settings);
                ca.destroy_backend().await;
            }
        }
        ca::PkiConfigurationEnum::Ca(ca) => {
            ca.service.as_ref().map(|c| c.destroy());
            let ca = ca.get_ca(&settings);
            ca.destroy_backend().await;
        }
    }
    drop(settings);
    if let Err(e) = std::fs::remove_file(&config_file) {
        println!("Failed to delete {}: {e}", config_file.display());
    }

    // Remove whichever key material exists. The sealed tpm2 key and the plaintext
    // credentials file are independent, so both are attempted rather than guessing from
    // whether the hardware happens to be reachable right now.
    for suffix in ["password.bin", "credentials.bin"] {
        let p = config_path.join(format!("{name}-{suffix}"));
        if !p.exists() {
            continue;
        }
        match std::fs::metadata(&p) {
            Ok(m) => {
                let mut perms = m.permissions();
                perms.set_readonly(false);
                if let Err(e) = std::fs::set_permissions(&p, perms) {
                    println!("Failed to make {} writable: {e}", p.display());
                }
            }
            Err(e) => println!("Failed to read the permissions of {}: {e}", p.display()),
        }
        match std::fs::remove_file(&p) {
            Ok(()) => println!("Delete {}", p.display()),
            Err(e) => println!("Failed to delete {}: {e}", p.display()),
        }
    }

    if proxy_name.exists() {
        match tokio::fs::remove_file(&proxy_name).await {
            Ok(()) => println!("Delete {}", proxy_name.display()),
            Err(e) => println!("Failed to delete {}: {e}", proxy_name.display()),
        }
    }

    // The restart drop-in that rust-iot-construct installed alongside the unit.
    // `Service::delete` only removes the unit file itself and would leave this
    // behind to be picked up by the next service built under the same name.
    #[cfg(target_os = "linux")]
    {
        let dropin =
            std::path::PathBuf::from(format!("/etc/systemd/system/rust-iot-{name}.service.d"));
        if dropin.exists() {
            match std::fs::remove_dir_all(&dropin) {
                Ok(()) => {
                    println!("Delete {}", dropin.display());
                    // Without a reload the daemon keeps a stale unit definition
                    // cached until something else reloads it.
                    let _ = std::process::Command::new("systemctl")
                        .arg("daemon-reload")
                        .status();
                }
                Err(e) => println!("Failed to remove {}: {e}", dropin.display()),
            }
        }
    }
}

/// Back one authority up, or refuse the whole destruction.
///
/// A backup is only worth having when it has been read back: the sqlite dump is
/// integrity checked and the mysql dump is verified to have completed, so an
/// empty or corrupt file never talks this program out of keeping the authority.
async fn backup_authority(
    storage: &ca::CaCertificateStorageBuilder,
    ca_name: &str,
    dest: &std::path::Path,
) {
    print!("Backing up {ca_name} to {} ... ", dest.display());
    let _ = std::io::stdout().flush();
    match storage.dump_backup(dest).await {
        Ok(()) => println!("done"),
        Err(e) => {
            println!("FAILED");
            println!("Refusing to destroy: the backup of {ca_name} failed: {e}");
            println!(
                "Fix the backup, or pass --skip-backup if losing this authority \
                 is acceptable."
            );
            std::process::exit(1);
        }
    }
}
