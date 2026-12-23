//! The main cgi application for the pki instance run on a web server

#![deny(missing_docs)]
#![deny(clippy::missing_docs_in_private_items)]
#![warn(unused_extern_crates)]
#![allow(unused)]
//For the html crate
#![recursion_limit = "512"]

mod applets;
mod ca;
mod hsm2;
mod tpm2;
mod utility;
mod webserver;

mod main_config;
use der::DecodePem;
use http_body_util::BodyExt;
pub use main_config::MainConfiguration;

use std::collections::HashMap;
use std::io::Read;
use std::sync::Arc;

use crate::utility::{PostContent, UserCert};

async fn run_command(
    action: Option<&str>,
    p: crate::utility::WebPageContext,
    get_map: HashMap<String, String>,
) -> cgi::Response {
    match action {
        Some("download_ca") => {
            let resp = ca::ca_get_cert(p).await;
            let b = resp
                .response
                .clone()
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let mut r = cgi::Response::new(b.to_vec());
            for h in resp.response.headers() {
                r.headers_mut().append(h.0, h.1.to_owned());
            }
            r
        }
        Some("request_signature") => {
            let resp = ca::ca_request(p).await;
            let b = resp
                .response
                .clone()
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("request_reject") => {
            let resp = ca::ca_reject_request(p).await;
            let b = resp
                .response
                .clone()
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("revoke_cert") => {
            let resp = ca::ca_revoke_certificate(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("submit_request") => {
            let resp = ca::ca_submit_request(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("view_cert") => {
            //TODO determine when to show https and when to show ssh certs?
            let resp = ca::ca_view_user_https_cert(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("privacy") => {
            let resp = ca::ca_privacy(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("admin") => {
            let resp = ca::ca_get_admin(p).await;
            let b = resp
                .response
                .clone()
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            if resp.response.headers().get("Content-Type").is_some() {
                let mut r = cgi::Response::new(b.to_vec());
                for h in resp.response.headers() {
                    r.headers_mut().append(h.0, h.1.to_owned());
                }
                r
            } else {
                let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
                cgi::html_response(200, response)
            }
        }
        Some("list_pending_requests") => {
            let resp = ca::ca_list_https_requests(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("request_sign") => {
            let resp = ca::ca_sign_request(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("get_cert") => {
            let resp = ca::ca_get_user_cert(p).await;
            let b = resp
                .response
                .clone()
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            if resp.response.headers().get("Content-Type").is_some() {
                let mut r = cgi::Response::new(b.to_vec());
                for h in resp.response.headers() {
                    r.headers_mut().append(h.0, h.1.to_owned());
                }
                r
            } else {
                let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
                cgi::html_response(200, response)
            }
        }
        Some("view_all_certs") => {
            let resp = ca::ca_view_all_certs(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("add_applet") => {
            let resp = ca::ca_add_applet_form(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("view_applet") => {
            let resp = ca::ca_view_applet(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("refresh_certificate_search") => {
            let resp = ca::ca_refresh_certificate_search(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("api") => {
            let resp = ca::ca_api(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
        Some("register_android") => {
            if get_map.get("check").is_some() {
                let resp = ca::ca_get_user_cert(p).await;
                let b = resp
                    .response
                    .clone()
                    .into_body()
                    .collect()
                    .await
                    .unwrap_or_default()
                    .to_bytes();
                let b = b.as_ref();
                if resp.response.headers().get("Content-Type").is_some() {
                    let mut r = cgi::Response::new(b.to_vec());
                    for h in resp.response.headers() {
                        r.headers_mut().append(h.0, h.1.to_owned());
                    }
                    r
                } else {
                    let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
                    cgi::html_response(200, response)
                }
            } else {
                let resp = ca::ca_submit_request(p).await;
                let b = resp
                    .response
                    .into_body()
                    .collect()
                    .await
                    .unwrap_or_default()
                    .to_bytes();
                let b = b.as_ref();
                let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
                cgi::html_response(200, response)
            }
        }
        _ => {
            let resp = ca::ca_main_page(p).await;
            let b = resp
                .response
                .into_body()
                .collect()
                .await
                .unwrap_or_default()
                .to_bytes();
            let b = b.as_ref();
            let response: String = String::from_utf8(b.to_vec()).unwrap_or_default();
            cgi::html_response(200, response)
        }
    }
}

fn main() {
    /// Serve the single request this cgi process was started for.
    async fn handle_request(request: cgi::Request) -> cgi::Response {
        env_logger::Builder::from_env(env_logger::Env::default().default_filter_or("error")).init();
        let Ok(mut config) = std::fs::File::open("./config.bin") else {
            return cgi::html_response(500, "Invalid configuration 1");
        };
        let mut contents = Vec::new();
        if config.read_to_end(&mut contents).is_err() {
            return cgi::html_response(500, "Invalid configuration 2");
        }
        let mut password_combined: Option<zeroize::Zeroizing<Vec<u8>>> = None;
        let settings =
            MainConfiguration::load("./".into(), "default", contents, &mut password_combined).await;

        let post_data = request.body().clone();
        let post_data = hyper::body::Bytes::from(post_data);
        let mut headers = hyper::HeaderMap::new();
        for a in request.headers().iter() {
            headers.insert(a.0, a.1.clone());
        }
        let post_data = PostContent::new(Some(post_data), headers);
        let admin_csr = {
            let f = std::fs::File::open("./admin.csr").ok();
            if let Some(mut f) = f {
                let mut s = String::new();
                let Ok(_a) = f.read_to_string(&mut s) else {
                    return cgi::html_response(500, "FAILED to read admin csr contents");
                };
                Some(s)
            } else {
                None
            }
        };
        let hsm = match settings
            .pki
            .init_hsm(
                &"./".into(),
                "default",
                &settings,
                admin_csr.as_ref(),
                password_combined.as_ref(),
            )
            .await
        {
            Ok(h) => h,
            Err(e) => {
                return cgi::html_response(500, format!("FAILED to init hsm {:?}", e));
            }
        };
        let pki = match ca::PkiInstance::load(hsm.clone(), &settings).await {
            Ok(e) => e,
            Err(e) => return cgi::html_response(500, format!("Failed to load pki - {:?}", e)),
        };
        let pki = Arc::new(futures_util::lock::Mutex::new(pki));

        let get_map = {
            let mut get_map = HashMap::new();
            let get_data = request.headers().get("x-cgi-query-string");
            if let Some(get_data) = get_data {
                if let Ok(get_data) = get_data.to_str() {
                    let get_split = get_data.split('&');
                    for get_elem in get_split {
                        let mut ele_split = get_elem.split('=').take(2);
                        let i1 = ele_split.next().unwrap_or_default();
                        let i2 = ele_split.next().unwrap_or_default();
                        get_map.insert(i1.to_owned(), i2.to_owned());
                    }
                }
            }
            get_map
        };

        let post_map = {
            let mut get_map = HashMap::new();
            if let Some(c) = request.headers().get("x-cgi-content-type") {
                if let Ok(c) = c.to_str() {
                    if "application/x-www-form-urlencoded" == c {
                        let body = request.body();
                        let a: String = String::from_utf8(body.clone()).unwrap_or_default();
                        let get_data = a;
                        let get_data = get_data;
                        let get_split = get_data.split('&');
                        for get_elem in get_split {
                            let mut ele_split = get_elem.split('=').take(2);
                            let i1 = ele_split.next().unwrap_or_default();
                            let i2 = ele_split.next().unwrap_or_default();
                            let s = urlencoding::decode(i2)
                                .unwrap_or_default()
                                .into_owned()
                                .to_string();
                            get_map.insert(i1.to_owned(), s);
                        }
                    }
                }
            }
            get_map
        };

        let mut ucerts = utility::UserCerts::new();
        if let Ok(cert) = std::env::var("SSL_CLIENT_CERT") {
            if let Ok(c) = x509_cert::Certificate::from_pem(cert) {
                ucerts.inner.push(UserCert::HttpsCert(c));
            }
        }

        let domain = request
            .headers()
            .get("host")
            .map(|h| h.to_str().ok())
            .flatten()
            .unwrap_or_default();

        // The front end web server asserts this value (it is `REMOTE_ADDR` from its own
        // socket), which is the most anyone can say about the caller of a cgi process.
        // Audit records take it as-is; the port is not passed along, so it is recorded
        // as 0.
        let peer = request
            .headers()
            .get("x-cgi-remote-addr")
            .and_then(|a| a.to_str().ok())
            .and_then(|a| {
                a.parse::<std::net::SocketAddr>().ok().or_else(|| {
                    a.parse::<std::net::IpAddr>()
                        .map(|ip| std::net::SocketAddr::new(ip, 0))
                        .ok()
                })
            });

        let p = crate::utility::WebPageContext {
            delivery: main_config::PageDelivery::Cgi,
            https: true,
            domain: domain.to_string(),
            page: request.uri().to_string().into(),
            post: post_data,
            get: get_map.clone(),
            proxy: String::new(),
            logincookie: None,
            peer,
            pool: None,
            user_certs: ucerts,
            pki_type: settings.pki.clone().into(),
            pki: pki.clone(),
        };

        // The same site isolation the dedicated server applies, here keyed on the `action`
        // parameter because everything the cgi binary does is selected that way.
        //
        // Identity in this deployment is the client certificate the web server forwards
        // through `SSL_CLIENT_CERT`, which a browser will offer again on a request started by
        // some other site, so a state changing action has to be able to show where it came
        // from. The web server turns `HTTP_SEC_FETCH_SITE` and `HTTP_ORIGIN` into ordinary
        // request headers for us.
        let action = post_map
            .get("action")
            .or_else(|| get_map.get("action"))
            .map(|a| a.as_str());
        if let Some(action) = action {
            if utility::is_mutating_action(action) {
                let hdrs = request.headers();
                let cross_site = utility::cross_site_state_change(
                    hdrs.get("sec-fetch-site").and_then(|v| v.to_str().ok()),
                    hdrs.get("origin").and_then(|v| v.to_str().ok()),
                    hdrs.get("host").and_then(|v| v.to_str().ok()),
                );
                if cross_site {
                    service::log::warn!("Refusing a cross site request to action {action}");
                    return cgi::html_response(
                        403,
                        "cross site requests may not change the state of an authority",
                    );
                }
            }
        }

        if let Some(action) = post_map.get("action") {
            return run_command(Some(action), p, get_map).await;
        }
        run_command(
            get_map.clone().get("action").map(|a| a.as_str()),
            p,
            get_map,
        )
        .await
    }

    // The published `cgi` crate only drives a synchronous request handler, so the runtime is
    // built here and entered from the closure below. A cgi process exists to serve exactly one
    // request, so blocking on it gives up nothing the fork's `handle_async` provided. The
    // single threaded runtime is the one `#[tokio::main(flavor = "current_thread")]` used.
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .expect("Failed to start the async runtime");

    cgi::handle(|request| runtime.block_on(handle_request(request)))
}
