#![deny(missing_docs)]
#![deny(clippy::missing_docs_in_private_items)]
#![warn(unused_extern_crates)]
#![allow(unused)]

//! This program is for managing iot devices.

//For the html crate
#![recursion_limit = "512"]

pub mod applets;
mod ca;
mod hsm2;
mod tpm2;
mod utility;

use std::io::Write;
use std::sync::Arc;

use hyper::header::HeaderValue;

mod webserver;

mod main_config;
pub use main_config::MainConfiguration;
use tokio::io::AsyncReadExt;
use userprompt::Prompting;
use zeroize::Zeroizing;

use webserver::*;

/// Liveness and dependency endpoint for monitoring and load balancers.
///
/// Deliberately cheap and unauthenticated: the status code answers whether the
/// web layer is up, whether every authority's storage answers, and whether the
/// https certificate has usable life left. 200 with `ok` when all of it holds,
/// 503 with one problem per line when it does not. The hsm itself is not
/// queried; reaching it costs more than a poll interval should.
async fn health_check(s: WebPageContext) -> webserver::WebResponse {
    let problems = {
        let pki = s.pki.lock().await;
        pki.health_problems().await
    };
    let (status, body) = if problems.is_empty() {
        (hyper::http::StatusCode::OK, "ok\n".to_string())
    } else {
        service::log::warn!("/health reported problems: {}", problems.join("; "));
        (
            hyper::http::StatusCode::SERVICE_UNAVAILABLE,
            format!("{}\n", problems.join("\n")),
        )
    };
    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();
    response.status = status;
    let body = http_body_util::Full::new(hyper::body::Bytes::from(body));
    webserver::WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie,
    }
}

///The page that redirects to /main.rs
async fn main_redirect(s: WebPageContext) -> webserver::WebResponse {
    let response = hyper::Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    let url = match &s.pki_type {
        ca::SimplifiedPkiConfigurationEnum::AddedCa => format!("{}ca", s.proxy),
        ca::SimplifiedPkiConfigurationEnum::Pki => format!("{}pki", s.proxy),
        ca::SimplifiedPkiConfigurationEnum::Ca => format!("{}ca", s.proxy),
    };

    response.status = hyper::http::StatusCode::from_u16(302).unwrap();
    response
        .headers
        .insert("Location", HeaderValue::from_str(&url).unwrap());

    let body = http_body_util::Full::new(hyper::body::Bytes::from("I am GRooT?"));
    webserver::WebResponse {
        response: hyper::http::Response::from_parts(response, body),
        cookie: s.logincookie,
    }
}

use clap::Parser;

use crate::hsm2::SecurityModuleTrait;
use crate::utility::WebPageContext;
/// Arguments for creating an iot instance
#[derive(Parser, Debug)]
#[command(version, about, long_about = None)]
struct Args {
    /// The name of the instance
    #[arg(short, long)]
    name: Option<String>,

    /// The config path to override the default with
    #[arg(short, long)]
    config: Option<String>,

    /// The program should run for test mode
    #[arg(long, default_value_t = false)]
    test: bool,

    /// The program should run enable the shutdown trigger
    #[arg(long, default_value_t = false)]
    shutdown: bool,
}

/// The main function for the service
async fn smain() {
    #[cfg(target_family = "windows")]
    {
        std::panic::set_hook(Box::new(|p| {
            service::log::debug!("Panic {:?}", p);
        }))
    }

    let args = Args::parse();
    let config_path = if let Some(p) = args.config {
        std::path::PathBuf::from(p).canonicalize().unwrap()
    } else {
        crate::main_config::default_config_path()
    };
    std::env::set_current_dir(&config_path).expect("Failed to switch to config directory");

    unsafe {
        std::env::set_var("SOFTHSM2_CONF", config_path.join("softhsm2.conf"));
    }

    let name = args.name.unwrap_or("default".to_string());

    service::log::debug!("Load config from {:?}", config_path);
    service::log::debug!(
        "Current path is {}",
        std::env::current_dir().unwrap().display()
    );

    let mut static_map = std::collections::HashMap::new();
    let mut router = webserver::WebRouter::new();
    router.register("/health", health_check);
    router.register("", main_redirect);
    router.register("/", main_redirect);

    let mut settings_con = Vec::new();
    let pb = config_path.join(main_config::config_file_name(&name));
    service::log::debug!("Opening {}", pb.display());
    let mut f = tokio::fs::File::open(pb).await.unwrap();
    f.read_to_end(&mut settings_con).await.unwrap();

    let mut password_combined: Option<zeroize::Zeroizing<Vec<u8>>> = None;
    let settings: MainConfiguration = MainConfiguration::load(
        config_path.clone(),
        &name,
        settings_con,
        &mut password_combined,
    )
    .await;

    settings.pki.set_log_level();

    let admin_csr = std::env::var("ADMIN_CSR").ok();

    let hsm: Arc<hsm2::SecurityModule> = settings
        .pki
        .init_hsm(
            &config_path,
            &name,
            &settings,
            admin_csr.as_ref(),
            password_combined.as_ref(),
        )
        .await
        .unwrap();

    hsm.list_certificates();

    let (shutdown_send, mut shutdown_recv) = tokio::sync::mpsc::unbounded_channel::<()>();

    let settings = Arc::new(settings);
    let mut pki = ca::PkiInstance::load(hsm.clone(), &settings).await.unwrap(); //TODO remove this unwrap?

    pki.check_for_existing_https_certificate();

    let proxy_map = pki.build_proxy_map();

    ca::ca_register(&pki, &mut router);
    ca::ca_register_files(&pki, &mut static_map);
    if args.shutdown {
        pki.set_shutdown(shutdown_send);
        ca::ca_register_test(&pki, &mut router);
    }

    let mut extra_configs = Vec::new();
    {
        let mut i = 0;
        loop {
            let mut contents = Vec::new();
            let pb = config_path.join(format!("{name}-extra-config{i}.toml"));
            service::log::debug!("Checking for extra config {}", pb.display());
            if let Ok(mut f) = tokio::fs::File::open(&pb).await {
                service::log::debug!("Opening extra config {}", pb.display());
                f.read_to_end(&mut contents).await.unwrap();
                let ec = main_config::do_tpm2_decryption(
                    &mut password_combined,
                    contents,
                    &config_path,
                    &name,
                    &main_config::config_aad_name(&pb),
                )
                .await;
                extra_configs.push(ec);
                i += 1;
            } else {
                break;
            }
        }
    }
    pki.register_extra_configs(extra_configs, hsm, &settings)
        .await;

    let mysql_pool = pki.connect_to_mysql();

    let root = pki.get_static_root();
    let pki = Arc::new(futures::lock::Mutex::new(pki));

    let hc = HttpContext {
        delivery: main_config::PageDelivery::DedicatedServer,
        static_map,
        dirmap: router,
        root,
        proxy: proxy_map,
        cookiename: "rustcookie".to_string(),
        pool: mysql_pool,
        settings: settings.clone(),
        pki: pki.clone(),
    };

    if !hc.proxy.is_empty() {
        for (domain, proxy) in &hc.proxy {
            service::log::info!("Using {} as the proxy path for {}", proxy, domain);
        }
    } else {
        service::log::info!("Not using a proxy path");
    }

    let hc = Arc::new(hc);

    let mut tasks: tokio::task::JoinSet<Result<(), webserver::ServiceError>> =
        tokio::task::JoinSet::new();

    if !args.test {
        crate::ca::PkiInstance::start_web_services(pki, &mut tasks, hc.clone()).await;
        tokio::select! {
            r = tasks.join_next() => {
                service::log::error!("A task exited {r:?}, closing server in 5 seconds");
                tokio::time::sleep(tokio::time::Duration::from_millis(5000)).await;
                // A service task ending on its own means a listener went down.
                // Exit non-zero so the unit's `Restart=on-failure` drop-in brings
                // the service back; on a status of zero systemd treats the stop
                // as deliberate. The tasks themselves only return Ok from the
                // ctrl-c branch of their own loops, so an Ok result here is the
                // graceful case (a plain ctrl-c races both arms of this select).
                if !matches!(r, Some(Ok(Ok(())))) {
                    std::process::exit(1);
                }
            }
            _ = tokio::signal::ctrl_c() => {}
            _ = shutdown_recv.recv() => {}
        }
    }
    service::log::error!("Closing server now");
}

service::ServiceAsyncMacro!(service_starter, smain, u64);

#[tokio::main]
async fn main() -> Result<(), u32> {
    let args = Args::parse();

    let name = args.name.unwrap_or("default".to_string());

    let service = service::Service::new(format!("rust-iot-{}", name));
    service.new_log(service::LogLevel::Debug);
    if let Err(e) = service::DispatchAsync!(service, service_starter) {
        Err(e)
    } else {
        Ok(())
    }
}
