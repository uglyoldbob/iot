#![warn(missing_docs)]
#![allow(unused)]

//! Access control testing for the web based configuration tool.
//!
//! The configuration tool collects the hardware security module pins, the admin credentials
//! and finally hands back the key that decrypts the certificate authority configuration, so
//! every control in `cgi_security` is load bearing. These tests cover:
//! - Refusing to run at all, and refusing to run over plain http
//! - The bootstrap token that authorizes a run, including a timing safe comparison
//! - Sessions: one per address, expiry, csrf enforcement, and being destroyed on completion
//! - Lockout after repeated bad tokens
//! - The response headers that keep secrets out of caches and frames

#[path = "../src/cgi_security.rs"]
mod cgi_security;

#[path = "../src/applets/mod.rs"]
mod applets;

#[path = "../src/ca/ca_common.rs"]
mod ca;

#[path = "../src/hsm2.rs"]
mod hsm2;

#[path = "../src/main_config.rs"]
mod main_config;
pub use main_config::MainConfiguration;

#[path = "../src/utility.rs"]
mod utility;

#[path = "../src/tpm2.rs"]
mod tpm2;

use cgi_security::Refusal;

/// Test that plain http is refused however it is dressed up
#[test]
fn only_tls_is_accepted() {
    // Nothing says the connection is encrypted.
    assert!(!cgi_security::transport_secure_from(None, None, false));
    assert!(!cgi_security::transport_secure_from(
        Some("off"),
        Some("https"),
        false
    ));
    // The common gateway interface variable set by the web server is accepted.
    assert!(cgi_security::transport_secure_from(Some("on"), None, false));
    assert!(cgi_security::transport_secure_from(Some("1"), None, false));
    assert!(cgi_security::transport_secure_from(
        Some("  ON "),
        None,
        false
    ));
}

/// Test that a client cannot claim its way onto a secure connection
///
/// `x-forwarded-proto` is an ordinary request header, so a client sending plain http can set
/// it to whatever it likes. It is only believed when the operator has said a tls terminating
/// proxy owns the value.
#[test]
fn forwarded_proto_needs_an_opt_in() {
    assert!(!cgi_security::transport_secure_from(
        None,
        Some("https"),
        false
    ));
    assert!(cgi_security::transport_secure_from(
        None,
        Some("https"),
        true
    ));
    // Even opted in, plain http stays plain http.
    assert!(!cgi_security::transport_secure_from(
        None,
        Some("http"),
        true
    ));
    // The first entry of a proxy chain is the client facing one.
    assert!(cgi_security::transport_secure_from(
        None,
        Some("https, http"),
        true
    ));
    assert!(!cgi_security::transport_secure_from(
        None,
        Some("http, https"),
        true
    ));
}

/// Test which configuration values count as yes
#[test]
fn truthy_values_are_recognized() {
    for yes in ["1", "on", "ON", " true ", "yes"] {
        assert!(cgi_security::truthy_from(Some(yes)), "{yes} should be on");
    }
    for no in ["", "0", "off", "no", "false", "banana"] {
        assert!(!cgi_security::truthy_from(Some(no)), "{no} should be off");
    }
    assert!(!cgi_security::truthy_from(None));
}

/// Test that the bootstrap token has to match exactly
#[test]
fn the_bootstrap_token_must_match() {
    let authority = cgi_security::Authority::from_secret("correct horse".to_string());

    assert!(authority.check(Some("correct horse")));
    assert!(!authority.check(None));
    assert!(!authority.check(Some("")));
    assert!(!authority.check(Some("correct horsemint")));
    assert!(!authority.check(Some("Correct horse")));
}

/// Test that the token comparison does not accept a different length
///
/// The comparison folds the length difference into a single byte accumulator. A previous
/// version derived that byte from `len ^ len`, which silently became zero when the lengths
/// differed by a multiple of 256, making a padded token compare equal.
#[test]
fn a_padded_token_is_not_accepted() {
    let authority = cgi_security::Authority::from_secret("a".to_string());

    // Same leading byte, length differs by exactly 256.
    let mut padded = String::from("a");
    padded.push_str(&"\0".repeat(256));
    assert_eq!(padded.len() - 1, 256);
    assert!(
        !authority.check(Some(&padded)),
        "a token padded to a multiple of 256 was accepted"
    );

    // And the byte at the end of a longer guess must not be able to hide either.
    assert!(!authority.check(Some("ab")));
    assert!(!authority.check(Some("")));
}

/// Test that the session cookie cannot be read by scripts or sent anywhere but tls
#[test]
fn the_session_cookie_is_locked_down() {
    let cookie = cgi_security::session_cookie("abc123");

    assert!(cookie.starts_with("rust_iot_construct=abc123;"), "{cookie}");
    for attribute in ["Secure", "HttpOnly", "SameSite=Strict", "Path=/"] {
        assert!(cookie.contains(attribute), "{cookie} missing {attribute}");
    }
}

/// Test reading the session identifier back out of a request
#[test]
fn cookies_are_parsed() {
    let header = "other=1; rust_iot_construct=deadbeef; session=2";

    assert_eq!(
        cgi_security::parse_cookie(header, cgi_security::SESSION_COOKIE).as_deref(),
        Some("deadbeef")
    );
    assert_eq!(
        cgi_security::parse_cookie(header, "missing").as_deref(),
        None
    );
    assert_eq!(
        cgi_security::parse_cookie("", cgi_security::SESSION_COOKIE).as_deref(),
        None
    );
}

/// Create a store in a directory only this user can enter.
fn test_store() -> (tempfile::TempDir, cgi_security::Store) {
    let dir = tempfile::TempDir::new().unwrap();
    let store = cgi_security::Store::at(dir.path().to_path_buf()).unwrap();
    (dir, store)
}

/// Test that a session survives the request that made it and dies with the run
#[test]
fn sessions_are_kept_on_the_server() {
    let (_dir, store) = test_store();

    let session = store.begin("203.0.113.7").expect("Failed to begin session");
    let loaded = store.load("203.0.113.7").expect("Failed to load session");
    assert_eq!(loaded.id, session.id);

    // Something the client has not been given must be able to change it, and only that.
    assert!(loaded.check_csrf(Some(&session.csrf)));
    assert!(!loaded.check_csrf(Some("guessed")));
    assert!(!loaded.check_csrf(None));

    let mut loaded = loaded;
    loaded.answers = "name = \"changed\"".to_string();
    store.save(&mut loaded).unwrap();
    assert_eq!(
        store.load("203.0.113.7").unwrap().answers,
        "name = \"changed\""
    );

    // Finishing the run takes the collected pins and passwords with it.
    store.end("203.0.113.7");
    assert!(store.load("203.0.113.7").is_none());
}

/// Test that the session of one address is not usable from another
#[test]
fn sessions_are_bound_to_an_address() {
    let (_dir, store) = test_store();

    let session = store.begin("203.0.113.7").unwrap();
    assert!(
        store.load("198.51.100.4").is_none(),
        "a session was readable from a different address"
    );
    // Even holding the identifier, it belongs to the address that started it.
    assert!(store.load("198.51.100.4").map(|s| s.id) != Some(session.id));
}

/// Test that two runs cannot proceed from one address at once
#[test]
fn one_run_at_a_time_per_address() {
    let (_dir, store) = test_store();

    store.begin("203.0.113.7").unwrap();
    let second = store.begin("203.0.113.7");
    assert!(
        matches!(second, Err(Refusal::AlreadyRunning)),
        "a second concurrent run was allowed"
    );

    // A different address is unaffected.
    assert!(store.begin("198.51.100.4").is_ok());
}

/// Test that the state written for a session cannot be read by anybody else
#[test]
#[cfg(unix)]
fn session_files_are_private() {
    use std::os::unix::fs::PermissionsExt;

    let dir = tempfile::TempDir::new().unwrap();
    let store = cgi_security::Store::at(dir.path().to_path_buf()).unwrap();
    store.begin("203.0.113.7").unwrap();

    // The file is named after a hash of the address, so find it by its suffix.
    let mut found = None;
    for entry in std::fs::read_dir(dir.path()).unwrap().flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        if name.ends_with(".session") {
            found = Some(entry.path());
        }
    }
    let path = found.expect("No session file was written");
    let file_mode = std::fs::metadata(&path).unwrap().permissions().mode();
    let dir_mode = std::fs::metadata(dir.path()).unwrap().permissions().mode();
    assert_eq!(file_mode & 0o777, 0o600, "session file mode {file_mode:#o}");
    assert_eq!(dir_mode & 0o777, 0o700, "state dir mode {dir_mode:#o}");
}

/// Test that repeated bad tokens stop the guessing
#[test]
fn bad_tokens_lock_the_address_out() {
    let (_dir, store) = test_store();

    assert!(store.check_lockout("203.0.113.7").is_ok());
    for _ in 0..4 {
        store.note_failure("203.0.113.7");
    }
    // The fifth attempt is the last one allowed through.
    assert!(store.check_lockout("203.0.113.7").is_ok());
    store.note_failure("203.0.113.7");
    assert!(
        matches!(
            store.check_lockout("203.0.113.7"),
            Err(Refusal::LockedOut(_))
        ),
        "lockout did not engage"
    );

    // Locking out one address must not stop the real operator on another.
    assert!(store.check_lockout("198.51.100.4").is_ok());

    store.clear_failures("203.0.113.7");
    assert!(store.check_lockout("203.0.113.7").is_ok());
}

/// Test that a refusal never quotes back the secret it was given
#[test]
fn refusals_do_not_leak() {
    let response = cgi_security::refusal(&Refusal::Unauthorized);
    let body = String::from_utf8_lossy(response.body()).into_owned();
    assert_eq!(response.status().as_u16(), 401);
    assert!(body.contains("Incorrect bootstrap token"), "{body}");

    // The endpoint is invisible rather than merely closed when it is switched off.
    let response = cgi_security::refusal(&Refusal::Disabled);
    assert_eq!(response.status().as_u16(), 404);
}

/// Test that every response forbids caching, framing and MIME guessing
#[test]
fn responses_forbid_caching_and_framing() {
    let response = cgi_security::html_response(200, "<html></html>");
    let headers = response.headers();

    assert!(
        headers["cache-control"]
            .to_str()
            .unwrap()
            .contains("no-store"),
        "a page of this wizard contains pins"
    );
    assert_eq!(headers["x-frame-options"], "DENY");
    assert_eq!(headers["x-content-type-options"], "nosniff");
    assert_eq!(headers["referrer-policy"], "no-referrer");
    assert!(headers["content-security-policy"]
        .to_str()
        .unwrap()
        .contains("frame-ancestors 'none'"));

    // The finished bundle holds the key that unlocks the configuration.
    let zip = cgi_security::zip_response(vec![1, 2, 3]);
    assert!(zip.headers()["content-disposition"]
        .to_str()
        .unwrap()
        .contains("attachment"));
    assert!(zip.headers()["cache-control"]
        .to_str()
        .unwrap()
        .contains("no-store"));
}

/// The checks below drive the built program the way a web server would, because a gate that
/// is only tested as a library function is not known to be on the path a request takes.
mod endpoint {
    use std::io::Write;
    use std::process::{Command, Stdio};

    /// One invocation of the configuration cgi, with the environment a web server would give
    /// it, returning everything it printed.
    ///
    /// `CONTENT_LENGTH` is set from the body here rather than by each caller, because the cgi
    /// layer reads exactly that many bytes: get it wrong and the request silently arrives with
    /// no form fields at all.
    fn run(env: &[(&str, &str)], body: &str) -> String {
        let exe = assert_cmd::cargo::cargo_bin!("rust-iot-cgi-construct");
        let mut child = Command::new(exe)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            // Never inherit these from the test process.
            .env_remove("HTTPS")
            .env_remove("RUST_IOT_ALLOW_CONSTRUCT_CGI")
            .env_remove("RUST_IOT_TRUST_PROXY")
            .env_remove("RUST_IOT_CONSTRUCT_TOKEN")
            .env_remove("RUST_IOT_CONSTRUCT_TOKEN_FILE")
            .env_remove("RUST_IOT_CONSTRUCT_HSTS")
            .env_remove("RUST_IOT_CONSTRUCT_STATE_DIR")
            .env("REQUEST_METHOD", "GET")
            .env("SERVER_PROTOCOL", "HTTP/1.1")
            .env("CONTENT_TYPE", "application/x-www-form-urlencoded")
            .envs(env.iter().copied())
            .env("CONTENT_LENGTH", body.len().to_string())
            .spawn()
            .expect("Failed to start the configuration cgi");
        child
            .stdin
            .as_mut()
            .expect("No stdin")
            .write_all(body.as_bytes())
            .expect("Failed to write the request");
        // Close stdin or the program waits for a body forever.
        drop(child.stdin.take());
        let output = child.wait_with_output().expect("Failed to wait");
        String::from_utf8_lossy(&output.stdout).into_owned()
    }

    /// The status line a run came back with.
    fn status(output: &str) -> u16 {
        let line = output
            .lines()
            .next()
            .unwrap_or_else(|| panic!("No status line in: {output}"));
        assert!(
            line.starts_with("Status: "),
            "Unexpected first line: {line}"
        );
        line[8..]
            .split_whitespace()
            .next()
            .unwrap()
            .parse()
            .expect("Non numeric status")
    }

    /// A run switched on, over tls, with a session directory and a known bootstrap token.
    struct Secure {
        dir: tempfile::TempDir,
        token: &'static str,
    }

    impl Secure {
        fn new() -> Self {
            let dir = tempfile::TempDir::new().unwrap();
            let token = "0f7a7ce2f4b04b3f9a3b6d3f5d2f9f7a0f7a7ce2f4b04b3f9a3b6d3f5d2f9f7a";
            std::fs::write(dir.path().join("construct.token"), format!("{token}\n")).unwrap();
            Self { dir, token }
        }

        fn env(&self) -> Vec<(String, String)> {
            vec![
                ("RUST_IOT_ALLOW_CONSTRUCT_CGI".into(), "1".into()),
                ("HTTPS".into(), "on".into()),
                (
                    "RUST_IOT_CONSTRUCT_TOKEN_FILE".into(),
                    self.dir
                        .path()
                        .join("construct.token")
                        .to_str()
                        .unwrap()
                        .to_string(),
                ),
                (
                    "RUST_IOT_CONSTRUCT_STATE_DIR".into(),
                    self.dir.path().to_str().unwrap().to_string(),
                ),
            ]
        }
    }

    /// Test that the endpoint is inert until an operator switches it on
    #[test]
    fn nothing_answers_until_it_is_enabled() {
        let output = run(&[], "");
        assert_eq!(status(&output), 404, "{output}");
        let output = run(&[("HTTPS", "on")], "");
        assert_eq!(status(&output), 404, "{output}");
    }

    /// Test that plain http is refused by the program, not only by the web server
    #[test]
    fn plain_http_is_refused() {
        let secure = Secure::new();
        let env = secure.env();
        // Everything is in place except the transport itself.
        let without_tls: Vec<(&str, &str)> = env
            .iter()
            .filter(|(k, _)| k != "HTTPS")
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        let output = run(&without_tls, "");
        assert_eq!(status(&output), 403, "{output}");
        assert!(output.contains("https"), "{output}");
    }

    /// Test that a client cannot claim its way past the tls requirement
    ///
    /// This is the specific bypass that trusting `x-forwarded-proto` by default would open.
    #[test]
    fn a_forged_forwarded_proto_does_not_upgrade_the_connection() {
        let secure = Secure::new();
        let env = secure.env();
        let refs: Vec<(&str, &str)> = env
            .iter()
            .filter(|(k, _)| k != "HTTPS")
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();

        // HTTP_X_FORWARDED_PROTO is how a web server passes that header through.
        let mut forged = refs.clone();
        forged.push(("HTTP_X_FORWARDED_PROTO", "https"));
        let output = run(&forged, "");
        assert_eq!(
            status(&output),
            403,
            "a plain http request claiming https was accepted"
        );

        // And it is accepted once the operator says a proxy owns that header.
        let mut trusted = forged.clone();
        trusted.push(("RUST_IOT_TRUST_PROXY", "1"));
        let output = run(&trusted, "");
        assert_ne!(status(&output), 403, "{output}");
    }

    /// Test that the tool refuses to run with nobody able to authorize
    #[test]
    fn it_will_not_run_without_a_configured_token() {
        let dir = tempfile::TempDir::new().unwrap();
        let output = run(
            &[
                ("RUST_IOT_ALLOW_CONSTRUCT_CGI", "1"),
                ("HTTPS", "on"),
                ("RUST_IOT_CONSTRUCT_STATE_DIR", dir.path().to_str().unwrap()),
                ("REQUEST_METHOD", "POST"),
                ("CONTENT_TYPE", "application/x-www-form-urlencoded"),
            ],
            "step=1&name=pki",
        );
        assert_eq!(status(&output), 503, "{output}");
        assert!(output.contains("construct.token"), "{output}");
    }

    /// Test that a wrong bootstrap token is refused, and does not start a session
    #[test]
    fn a_wrong_token_starts_nothing() {
        let secure = Secure::new();
        let env = secure.env();
        let refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        let output = run_with(&refs, "POST", "step=1&name=pki&bootstrap_token=guess");
        assert_eq!(status(&output), 401, "{output}");
        assert!(
            !output.to_lowercase().contains("set-cookie"),
            "a session was issued to a wrong token: {output}"
        );
    }

    /// A run with an explicit method and body.
    fn run_with(env: &[(&str, &str)], method: &str, body: &str) -> String {
        let mut all: Vec<(&str, &str)> = env.to_vec();
        all.push(("REQUEST_METHOD", method));
        run(&all, body)
    }

    /// Test that the right token starts a session over tls, with a locked down cookie
    #[test]
    fn the_right_token_opens_a_locked_down_session() {
        let secure = Secure::new();
        let env = secure.env();
        let refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        let output = run_with(
            &refs,
            "POST",
            &format!("step=1&name=pki&bootstrap_token={}", secure.token),
        );
        assert_eq!(status(&output), 200, "{output}");

        let lowered = output.to_lowercase();
        assert!(lowered.contains("set-cookie:"), "{output}");
        let cookie = lowered
            .lines()
            .find(|l| l.starts_with("set-cookie:"))
            .unwrap();
        for attribute in ["secure", "httponly", "samesite=strict"] {
            assert!(cookie.contains(attribute), "{cookie} missing {attribute}");
        }
        // Nothing may be cached: this page follows ones that held pins.
        assert!(
            lowered.contains("cache-control:") && lowered.contains("no-store"),
            "{output}"
        );
        assert!(lowered.contains("x-frame-options: deny"), "{output}");
    }

    /// Pull the anti forgery value out of a rendered step, the way a browser would.
    fn csrf_of(output: &str) -> String {
        // The builder emits `<input name="csrf" type="hidden" value="...">`, but do not depend
        // on the attribute order.
        let at_name = output
            .find("name=\"csrf\"")
            .unwrap_or_else(|| panic!("No csrf field in: {output}"));
        let marker = "value=\"";
        let start = output[at_name..]
            .find(marker)
            .unwrap_or_else(|| panic!("No csrf value in: {output}"))
            + at_name
            + marker.len();
        output[start..].split('"').next().unwrap().to_string()
    }

    /// Test that the collected secrets never travel through the browser
    ///
    /// The wizard used to carry its entire accumulated state, pins and passwords included, in
    /// a base64 hidden field on every page. This walks a real session up to the step that
    /// receives the hardware security module pins and checks that the page handed back holds
    /// neither them nor the state blob.
    #[test]
    fn collected_secrets_never_reach_the_browser() {
        let secure = Secure::new();
        let env = secure.env();
        let mut refs: Vec<(&str, &str)> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        // Step one, authorized by the bootstrap token, opens the session.
        let first = run_with(
            &refs,
            "POST",
            &format!("step=1&name=pki&bootstrap_token={}", secure.token),
        );
        assert_eq!(status(&first), 200, "{first}");
        let cookie = first
            .lines()
            .find(|l| l.to_lowercase().starts_with("set-cookie:"))
            .expect("No cookie issued")
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let cookie = Box::leak(cookie.into_boxed_str());
        refs.push(("HTTP_COOKIE", cookie));

        let csrf = csrf_of(&first);
        let csrf = csrf.as_str();

        // Ask for the hardware security module options.
        let page = run_with(&refs, "POST", &format!("step=2&csrf={csrf}"));
        assert_eq!(status(&page), 200, "{page}");

        // Submit the pins.
        let after = run_with(
            &refs,
            "POST",
            &format!("step=3&csrf={csrf}&hsm_path=&hsm_pin=11112222&hsm_pin2=11112222&hsm_slot="),
        );
        assert_eq!(status(&after), 200, "{after}");
        assert!(
            !after.contains("11112222"),
            "a hardware security module pin was handed back to the browser"
        );
        // The accumulated configuration must not be embedded any more either.
        assert!(
            !after.contains("name=\"object\""),
            "the client side state field is back: {after}"
        );
        // The pin now lives only in the session file, which `session_files_are_private` checks
        // is readable by nobody else.
    }

    /// Test that a step cannot be driven without the session's anti forgery token
    #[test]
    fn a_step_without_the_csrf_token_is_refused() {
        let secure = Secure::new();
        let env = secure.env();
        let refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        // Start a session for this address.
        let first = run_with(
            &refs,
            "POST",
            &format!("step=1&name=pki&bootstrap_token={}", secure.token),
        );
        let cookie_line = first
            .lines()
            .find(|l| l.to_lowercase().starts_with("set-cookie:"))
            .expect("No cookie issued");
        let value = cookie_line
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();

        // Now continue with the cookie but without the csrf token the page carried.
        let mut with_cookie = refs.clone();
        with_cookie.push(("HTTP_COOKIE", Box::leak(value.into_boxed_str())));
        let output = run_with(
            &with_cookie,
            "POST",
            "step=2&hsm_path=&hsm_pin=1&hsm_pin2=1",
        );
        assert_eq!(status(&output), 403, "{output}");
        assert!(output.contains("anti-forgery"), "{output}");
    }

    /// Test that the wizard can still be walked from start to finished bundle
    ///
    /// Moving the accumulated answers off the client and into a session file touched every
    /// step, so this drives the real program through the whole software-key path and checks
    /// that the state survives each hop. The form only pages are skipped because they collect
    /// nothing; every step here changes the stored configuration.
    #[test]
    fn the_wizard_survives_the_move_off_the_client() {
        let secure = Secure::new();
        let env = secure.env();
        let mut refs: Vec<(&str, &str)> =
            env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        let start = run_with(
            &refs,
            "POST",
            &format!("step=1&name=pki&bootstrap_token={}", secure.token),
        );
        assert_eq!(status(&start), 200, "{start}");
        let cookie = start
            .lines()
            .find(|l| l.to_lowercase().starts_with("set-cookie:"))
            .expect("No cookie issued")
            .split(':')
            .nth(1)
            .unwrap()
            .trim()
            .split(';')
            .next()
            .unwrap()
            .to_string();
        let cookie = Box::leak(cookie.into_boxed_str());
        refs.push(("HTTP_COOKIE", cookie));
        let csrf = csrf_of(&start);
        let csrf = csrf.as_str();

        // The security module, the names, the database and the proxy. Each apply step reads
        // what the previous ones stored, so a lost session shows up as a failure here.
        let steps = [
            (3, "hsm_path=&hsm_pin=11112222&hsm_pin2=11112222&hsm_slot="),
            (7, "names=localhost"),
            (
                9,
                "db_username=iot&db_password=dbpass&db_name=iot&db_url=127.0.0.1:3306",
            ),
            (11, "proxy_http=&proxy_https="),
            (13, "tpm2_required="),
            (17, "method=EcdsaSha384"),
            (20, "cert_path=/var/lib/rust-iot/certs"),
            (
                25,
                "admin_access_password=access1&admin_access_password2=access1\
                 &admin_password=admin1&admin_password2=admin1",
            ),
            (
                27,
                "common_name=Test CA&length_days=365&max_chain_length=1&ocsp_signature=on",
            ),
        ];
        // A master secret offered to any step must never be written to disk. The tpm2 step
        // used to hold on to it and save it, base64-free and in the clear, into the session
        // file for the rest of the run.
        let master_secret = "throwaway-master-secret-for-the-wizard";
        let assert_no_master_secret_on_disk = |stage: &str| {
            let needle = master_secret.as_bytes();
            let mut seen = 0;
            for entry in std::fs::read_dir(secure.dir.path())
                .unwrap()
                .flatten()
                .filter(|e| e.file_name().to_string_lossy().ends_with(".session"))
            {
                seen += 1;
                let bytes = std::fs::read(entry.path()).unwrap_or_default();
                assert!(
                    !bytes.windows(needle.len()).any(|w| w == needle),
                    "the master secret was persisted in {} during {stage}",
                    entry.path().display()
                );
            }
            // Without this the check above would pass simply because there was nothing to
            // read, which is not the property under test.
            assert!(seen > 0, "no session file existed during {stage}");
        };

        for (step, fields) in steps {
            // Step 13 is the tpm2 step, the one that used to keep the secret.
            let extra = if step == 13 {
                format!("master_secret={master_secret}&")
            } else {
                String::new()
            };
            let body = format!("step={step}&csrf={csrf}&{extra}{fields}");
            let output = run_with(&refs, "POST", &body);
            assert_eq!(
                status(&output),
                200,
                "step {step} failed:\n{}",
                output.lines().last().unwrap_or("")
            );
            assert_no_master_secret_on_disk(&format!("step {step}"));
        }

        // The confirmation page describes what is about to be made, including which hardware
        // the key would be bound to, and repeats none of the secrets.
        let confirm = run_with(&refs, "POST", &format!("step=28&csrf={csrf}"));
        assert_eq!(status(&confirm), 200, "{confirm}");
        assert!(confirm.contains("Test CA"), "summary lost the common name");
        for secret in ["11112222", "dbpass", "access1", "admin1"] {
            assert!(
                !confirm.contains(secret),
                "the confirmation page leaked {secret}"
            );
        }

        // And the run ends with the bundle, after which no session is left behind. The master
        // secret arrives here rather than from anywhere earlier, because this is the step that
        // seals with it; on a machine with no tpm it is simply not used.
        let done = run_with(
            &refs,
            "POST",
            &format!("step=29&csrf={csrf}&master_secret={master_secret}"),
        );
        // `done` is a lossy rendering of a binary zip body, so a fixed byte offset can land
        // inside a multi-byte character and panic the slice. That would replace whatever the
        // real assertion below reports with a slicing error, so take the prefix by characters.
        let head: String = done.chars().take(400).collect();
        assert_eq!(status(&done), 200, "{head}");
        assert!(
            done.contains("content-type: application/zip"),
            "no bundle produced: {head}"
        );
        assert!(done.contains("content-disposition: attachment"), "{head}");
        // The zip magic is all control bytes, so it survives the lossy conversion, and entry
        // names are stored uncompressed.
        assert!(
            done.contains("PK\u{3}\u{4}"),
            "the response is not a zip archive"
        );
        assert!(
            done.contains("config.bin"),
            "the bundle has no configuration"
        );
        assert!(
            done.contains("default-credentials.bin") || done.contains("default-password.bin"),
            "the bundle has nothing to unlock the configuration with"
        );
        // A sealed key cannot be opened without the salt it was stretched with, so the bundle
        // that carries one must carry the other beside it.
        if done.contains("default-password.bin") {
            assert!(
                done.contains("default-password.salt"),
                "the bundle sealed a key but left its salt behind: {head}"
            );
        }

        let leftover: Vec<_> = std::fs::read_dir(secure.dir.path())
            .unwrap()
            .flatten()
            .filter(|e| e.file_name().to_string_lossy().ends_with(".session"))
            .collect();
        assert!(
            leftover.is_empty(),
            "the session outlived the finished configuration"
        );
    }

    /// Test that repeated wrong tokens stop answering
    #[test]
    fn wrong_tokens_are_eventually_locked_out() {
        let secure = Secure::new();
        let env = secure.env();
        let refs: Vec<(&str, &str)> = env.iter().map(|(k, v)| (k.as_str(), v.as_str())).collect();

        for _ in 0..5 {
            let output = run_with(
                &refs,
                "POST",
                "step=1&name=pki&bootstrap_token=wrong-on-purpose",
            );
            assert_eq!(status(&output), 401, "{output}");
        }
        let output = run_with(
            &refs,
            "POST",
            &format!("step=1&name=pki&bootstrap_token={}", secure.token),
        );
        assert_eq!(status(&output), 429, "lockout did not engage: {output}");
    }
}

/// Test that the session identifier is only attached when there is one
#[test]
fn the_cookie_is_only_set_once() {
    let response = cgi_security::html_response(200, "<html></html>");
    assert!(response.headers().get("set-cookie").is_none());

    let cookie = cgi_security::session_cookie("abc");
    let response = cgi_security::with_cookie(
        cgi_security::html_response(200, "<html></html>"),
        Some(&cookie),
    );
    assert_eq!(response.headers()["set-cookie"], cookie.as_str());
}
