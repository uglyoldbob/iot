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

    /// The program should run for test mode
    #[arg(long, default_value_t = false)]
    test: bool,
}

#[tokio::main]
async fn main() {
    let args = Args::parse();

    let config_path = if let Some(p) = args.config {
        std::path::PathBuf::from(p)
    } else {
        crate::main_config::default_config_path()
    };

    let name = args.name;

    if !args.delete {
        println!("Enter yes two times to delete the configuration");
        let p: userprompt::Password2 =
            userprompt::Password2::prompt(Some("Delete?"), None).unwrap();
        if p.as_str() != "yes" {
            return;
        }
    }

    let mut exe = std::env::current_exe().unwrap();
    exe.pop();

    if !args.test {
        let mut service = service::Service::new(format!("rust-iot-{}", name));
        if service.exists() {
            let _ = service.stop();
            let _ = service.delete_async().await;
        }
    }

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
    std::fs::remove_file(config_file).unwrap();

    // Remove whichever key material exists. The sealed tpm2 key and the plaintext
    // credentials file are independent, so both are attempted rather than guessing from
    // whether the hardware happens to be reachable right now.
    for suffix in ["password.bin", "credentials.bin"] {
        let p = config_path.join(format!("{name}-{suffix}"));
        if !p.exists() {
            continue;
        }
        let mut perms = std::fs::metadata(&p).unwrap().permissions();
        perms.set_readonly(false);
        std::fs::set_permissions(&p, perms).unwrap();
        match std::fs::remove_file(&p) {
            Ok(()) => println!("Delete {}", p.display()),
            Err(e) => println!("Failed to delete {}: {e}", p.display()),
        }
    }

    let proxy_name = std::path::PathBuf::from(format!("./reverse-proxy-{}.txt", &name));
    if proxy_name.exists() {
        let _ = tokio::fs::remove_file(proxy_name).await;
    }
}
