//! This module is used to run a webserver.

use crate::ca::SimplifiedPkiConfigurationEnum;
use crate::main_config::PageDelivery;
use futures::{Future, FutureExt};
use hyper::{Request, Response, StatusCode};
use std::collections::HashMap;
use std::convert::Infallible;
use std::marker::PhantomData;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio_rustls::rustls::RootCertStore;

use crate::utility::{PostContent, UserCert, UserCerts, WebPageContext};
use cookie::Cookie;

/// Represents the response of an async function web handler. Contains web page data and cookie information.
pub struct WebResponse {
    /// The response to deliver to the web client.
    pub response: hyper::Response<http_body_util::Full<hyper::body::Bytes>>,
    /// The loginn cookie after processing has been done
    pub cookie: Option<String>,
}

/// Routes web requests to an async function
pub struct WebRouter<T> {
    /// The map used by the router
    pub r: HashMap<String, HashMapCallback<T>>,
}

impl<T> WebRouter<T> {
    /// Create a blank web router.
    pub fn new() -> Self {
        WebRouter { r: HashMap::new() }
    }

    /// Register an implementor of the WebHandlerTrait to handle the given path
    /// # Arguments
    /// * path - The exact path to handle
    /// * f - The object implementing WebHandlerTrait that handles the specified path
    pub fn direct_register<F: WebHandlerTrait<T>>(&mut self, path: &str, f: F) {
        self.r.insert(path.to_string(), Box::new((f)));
    }

    /// Register an async function to handle the given path
    /// # Arguments
    /// * path - The exact path to handle
    /// * f - The async function that handles the specified path
    pub fn register<F, R>(&mut self, path: &str, f: F)
    where
        F: Fn(T) -> R + Send + Sync + 'static,
        R: Future<Output = WebResponse> + Send + Sync + 'static,
    {
        let h = move |a: T| Box::pin(f(a));
        self.r.insert(path.to_string(), Box::new(h));
    }
}

/// The type to store in a hasmap when asyn fn are needed in a hashmap
type HashMapCallback<T> = Box<dyn WebHandlerTrait<T>>;

/// Used to stored async functions in a hashmap.
pub trait WebHandlerTrait<T>: Send + Sync + 'static {
    /// Call the contained async function
    fn call(&self, req: T) -> Pin<Box<dyn Future<Output = WebResponse> + Send + Sync>>;
}

impl<T, F: Send + Sync + 'static, R> WebHandlerTrait<T> for F
where
    F: Fn(T) -> R + Send + Sync,
    R: Future<Output = WebResponse> + Send + Sync + 'static,
{
    fn call(&self, req: T) -> Pin<Box<dyn Future<Output = WebResponse> + Send + Sync>> {
        Box::pin(self(req))
    }
}

/// The context necessary to respond to a web request.
pub struct HttpContext {
    /// What kind of method was used to deliver the page?
    pub delivery: PageDelivery,
    /// The map for static content, mapping urls to static content files
    pub static_map: HashMap<String, String>,
    /// The map that is used to route requests to the proper async function.
    pub dirmap: WebRouter<WebPageContext>,
    /// The root path for static files
    pub root: String,
    /// The name of the login cookie
    pub cookiename: String,
    /// This maps domain names to proxy names
    pub proxy: HashMap<String, String>,
    /// The optional mysql connection
    pub pool: Option<crate::utility::MySqlPool>,
    /// The application settings
    pub settings: Arc<crate::MainConfiguration>,
    /// The pki object
    pub pki: Arc<futures::lock::Mutex<crate::ca::PkiInstance>>,
}

/// Represents extra context for a web service
pub struct ExtraContext {
    /// True when the context is https
    pub https: bool,
    /// The optional list of user certificates
    pub user_certs: Arc<Option<Vec<x509_cert::Certificate>>>,
}

impl WebPageContext {
    /// The sub-directory a ca is published in, relative to the service that hosts it
    ///
    /// Only a pki has more than one ca, so only a pki nests a ca under its own
    /// sub-directory. `sd` is the value of [crate::ca::CaConfiguration::get_pki_name]
    pub fn ca_sub_directory<'a>(&self, sd: &'a str) -> &'a str {
        match &self.pki_type {
            crate::ca::SimplifiedPkiConfigurationEnum::Pki => sd,
            crate::ca::SimplifiedPkiConfigurationEnum::AddedCa => "",
            crate::ca::SimplifiedPkiConfigurationEnum::Ca => "",
        }
    }

    /// Build the host and path of an absolute url, without the scheme
    ///
    /// The android deep link is one of the places that needs the location but cannot
    /// carry a scheme
    pub fn get_absolute_location(&self, sd: &str, url: &str) -> String {
        format!(
            "{}/{}{}{}",
            self.domain,
            self.proxy,
            self.ca_sub_directory(sd),
            url
        )
    }

    /// Build an absolute url
    pub fn get_absolute_url(&self, sd: &str, url: &str) -> String {
        match self.delivery {
            PageDelivery::Cgi => {
                format!("{}", url)
            }
            PageDelivery::DedicatedServer => {
                let scheme = if self.https { "https" } else { "http" };
                format!("{}://{}", scheme, self.get_absolute_location(sd, url))
            }
        }
    }
}

/// Represents the information required to handle web requests
pub struct WebService<F, R, C> {
    /// The context of the web service
    context: Arc<C>,
    /// The address of the peer being served.
    ///
    /// Seeded with the listening address when the service is built, then replaced
    /// per connection from `listener.accept()` in both accept loops, because audit
    /// records need the caller's address rather than the socket we opened.
    pub addr: SocketAddr,
    /// True when https is involved
    https: bool,
    /// The user certificates for the request
    pub user_certs: Arc<Option<Vec<x509_cert::Certificate>>>,
    /// The async function called to service web requests
    f: F,
    /// Required to make it work
    _req: PhantomData<fn(Arc<C>, SocketAddr, R)>,
}

impl<F, R, S, C> WebService<F, R, C>
where
    F: Fn(Arc<C>, ExtraContext, SocketAddr, Request<R>) -> S,
    S: futures::Future,
{
    /// Create a new Self
    /// # Arguments
    /// * context - The context for the web service
    /// * addr - The address the service is listening on
    /// * f - The async function used to handle web requests
    pub fn new(context: Arc<C>, https: bool, addr: SocketAddr, f: F) -> Self {
        Self {
            context,
            addr,
            https,
            user_certs: Arc::new(None),
            f,
            _req: PhantomData,
        }
    }
}

impl<F, R, C> Clone for WebService<F, R, C>
where
    F: Clone,
{
    fn clone(&self) -> Self {
        Self {
            f: self.f.clone(),
            context: self.context.clone(),
            user_certs: self.user_certs.clone(),
            addr: self.addr,
            https: self.https,
            _req: PhantomData,
        }
    }
}

impl<C, F, ReqBody, Ret, ResBody, E> hyper::service::Service<Request<ReqBody>>
    for WebService<F, ReqBody, C>
where
    F: Fn(Arc<C>, ExtraContext, SocketAddr, Request<ReqBody>) -> Ret,
    Ret: futures::Future<Output = Result<Response<ResBody>, E>>,
    E: Into<Box<dyn std::error::Error + Send + Sync>>,
    ResBody: hyper::body::Body,
{
    type Response = Response<ResBody>;
    type Error = E;
    type Future = Ret;

    fn call(&self, req: Request<ReqBody>) -> Self::Future {
        let ec = ExtraContext {
            https: self.https,
            user_certs: self.user_certs.clone(),
        };
        (self.f)(self.context.clone(), ec, self.addr, req)
    }
}

/// Used to receive the full contents of a body and convert it into a `hyper::body::Frame<hyper::body::Bytes>`
pub struct BodyHandler {
    /// The body being handled
    pub b: hyper::body::Incoming,
}

impl Future for BodyHandler {
    type Output = Option<Result<hyper::body::Frame<hyper::body::Bytes>, hyper::Error>>;

    fn poll(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Self::Output> {
        let a = Pin::new(&mut self.b);
        hyper::body::Body::poll_frame(a, cx)
    }
}

/// Set to a true value to let a reverse proxy hand client certificates to this program in
/// the `ssl_client_cert` request header.
///
/// Leave this unset unless a proxy in front of this program owns that header. A header is
/// not proof of possession of a private key, so enabling it means trusting the proxy to
/// strip any value the real client sent and to substitute only a certificate it verified.
pub const TRUST_PROXY_CERT_ENV_VAR: &str = "RUST_IOT_TRUST_PROXY_CLIENT_CERT";

/// Whether the `ssl_client_cert` header has been opted into by the operator.
fn proxy_cert_header_trusted() -> bool {
    matches!(
        std::env::var(TRUST_PROXY_CERT_ENV_VAR)
            .unwrap_or_default()
            .trim()
            .to_ascii_lowercase()
            .as_str(),
        "1" | "on" | "true" | "yes"
    )
}

/// Resolve a url path against the static content root, refusing to leave it.
///
/// `root` is the directory holding the content, `url_path` the (possibly hostile) path
/// component of a request. Returns `None` when the request tries to escape `root`, when it
/// contains a parent directory component after resolution, or when nothing is there.
fn resolve_static_path(root: &str, url_path: &str) -> Option<std::path::PathBuf> {
    use std::path::Component;

    // A leading '/' would make `Path::join` discard the root entirely.
    let candidate = std::path::Path::new(root).join(url_path.trim_start_matches('/'));
    // Everything below the root must stay below it. Neither `..` nor a symlink may step
    // out, so the check happens on the canonical form of both sides.
    let root = std::fs::canonicalize(root).ok()?;
    let resolved = std::fs::canonicalize(candidate).ok()?;
    if !resolved.starts_with(&root) {
        return None;
    }
    // Defensive: a well formed content tree contains no parent components, and rejecting
    // them keeps a future caller that skips canonicalization from reintroducing the bug.
    if resolved
        .components()
        .any(|c| matches!(c, Component::ParentDir))
    {
        return None;
    }
    resolved.is_file().then_some(resolved)
}

#[cfg(test)]
mod tests {
    use super::resolve_static_path;

    /// A content root holding `secret.css`, plus a file outside it that must not be
    /// reachable.
    fn fixture() -> (tempfile::TempDir, String, String) {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("content");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::write(root.join("secret.css"), b"body{}\n").unwrap();
        let outside = dir.path().join("keys.bin");
        std::fs::write(&outside, b"do not serve me\n").unwrap();
        (
            dir,
            root.to_string_lossy().into_owned(),
            outside.to_string_lossy().into_owned(),
        )
    }

    #[test]
    fn a_plain_path_under_the_root_is_served() {
        let (_keep, root, _outside) = fixture();
        let got = resolve_static_path(&root, "/secret.css").expect("the file should resolve");
        assert!(got.starts_with(&root));
        assert!(got.ends_with("secret.css"));
    }

    #[test]
    fn parent_directory_components_cannot_escape_the_root() {
        let (_keep, root, _outside) = fixture();
        for attempt in [
            "/../keys.bin",
            "/../../keys.bin",
            "/subdir/../../../../keys.bin",
            "/./../keys.bin",
            "../keys.bin",
        ] {
            let resolved = resolve_static_path(&root, attempt);
            assert!(
                resolved.is_none(),
                "{attempt} escaped the content root to {resolved:?}"
            );
        }
    }

    #[test]
    fn an_absolute_url_path_cannot_discard_the_root() {
        // `Path::join` replaces everything when handed an absolute path, which is why the
        // leading slashes are stripped before joining.
        let (_keep, root, _outside) = fixture();
        assert!(resolve_static_path(&root, "///etc/passwd").is_none());
    }

    #[test]
    fn a_missing_file_and_a_directory_are_not_served() {
        let (_keep, root, _outside) = fixture();
        assert!(resolve_static_path(&root, "/nope.css").is_none());
        assert!(resolve_static_path(&root, "/").is_none());
    }

    #[cfg(unix)]
    #[test]
    fn a_symlink_cannot_lead_out_of_the_root() {
        let (_keep, root, outside) = fixture();
        std::os::unix::fs::symlink(&outside, std::path::Path::new(&root).join("leak.css")).unwrap();
        assert!(resolve_static_path(&root, "/leak.css").is_none());
    }
}

/// Read a header as text, treating a non utf8 value as absent.
fn header_str<'h>(hdrs: &'h hyper::HeaderMap, name: &str) -> Option<&'h str> {
    hdrs.get(name).and_then(|v| v.to_str().ok())
}

/// The largest request body this server will buffer.
///
/// Requests here are a certificate signing request, a form field, or a small applet
/// definition, so this is already generous. Without a ceiling a single client can make the
/// authority buffer as much as an attacker cares to send.
const MAX_REQUEST_BODY: usize = 8 * 1024 * 1024;

/// A plain text refusal, used for requests rejected before any page context exists.
fn refusal(
    status: StatusCode,
    message: &str,
) -> Response<http_body_util::Full<hyper::body::Bytes>> {
    let mut response = Response::new(http_body_util::Full::new(hyper::body::Bytes::from(
        message.to_string(),
    )));
    *response.status_mut() = status;
    // Stated explicitly so nothing can decide to reinterpret the text.
    response.headers_mut().insert(
        hyper::header::CONTENT_TYPE,
        hyper::header::HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    response.headers_mut().insert(
        hyper::header::X_CONTENT_TYPE_OPTIONS,
        hyper::header::HeaderValue::from_static("nosniff"),
    );
    response
}

/// Handle a web request
async fn handle<'a>(
    context: Arc<HttpContext>,
    ec: ExtraContext,
    addr: SocketAddr,
    req: Request<hyper::body::Incoming>,
) -> Result<Response<http_body_util::Full<hyper::body::Bytes>>, Infallible> {
    let (rparts, body) = req.into_parts();

    // Site isolation runs before the body is buffered, so that a request the server was
    // never going to honour cannot be used to consume memory either.
    //
    // Identity here is the client certificate the browser holds. That is precisely the
    // ambient credential a page on another site would try to borrow, and cookie scope does
    // not constrain it, so a state changing request has to be able to show that it started
    // at this site.
    if crate::utility::is_mutating_url(rparts.uri.path()) {
        if crate::utility::cross_site_state_change(
            header_str(&rparts.headers, "sec-fetch-site"),
            header_str(&rparts.headers, "origin"),
            header_str(&rparts.headers, "host"),
        ) {
            service::log::warn!("Refusing a cross site request to {}", rparts.uri.path());
            return Ok(refusal(
                StatusCode::FORBIDDEN,
                "cross site requests may not change the state of an authority",
            ));
        }
    }

    let mut post_data: Option<hyper::body::Bytes> = None;

    // Bound the read. A body over the limit is refused outright rather than buffered.
    use http_body_util::BodyExt;
    let limited = http_body_util::Limited::new(body, MAX_REQUEST_BODY);
    match limited.collect().await {
        Ok(collected) => {
            let bytes = collected.to_bytes();
            // Preserve the existing distinction between "no body" and "empty body".
            if !bytes.is_empty() {
                post_data = Some(bytes);
            }
        }
        Err(_) => {
            service::log::warn!("Refusing a request body over {} bytes", MAX_REQUEST_BODY);
            return Ok(refusal(
                StatusCode::PAYLOAD_TOO_LARGE,
                "request body too large",
            ));
        }
    }

    let post_data = PostContent::new(post_data, rparts.headers.to_owned());

    let mut get_map = HashMap::new();
    let get_data = rparts.uri.query().unwrap_or("");
    let get_split = get_data.split('&');
    for get_elem in get_split {
        let mut ele_split = get_elem.split('=').take(2);
        let i1 = ele_split.next().unwrap_or_default();
        let i2 = ele_split.next().unwrap_or_default();
        get_map.insert(i1.to_owned(), i2.to_owned());
    }

    let hdrs = rparts.headers;

    let cks_ga = hdrs.get_all("cookie");
    let mut cookiemap = HashMap::new();
    for c in cks_ga.into_iter() {
        if let Ok(c) = c.to_str() {
            for ck in c.split(';') {
                if let Ok(cookie) = Cookie::parse(ck) {
                    let (c1, c2) = cookie.name_value();
                    cookiemap.insert(c1.to_owned(), c2.to_owned());
                }
            }
        }
    }

    let response = Response::new("dummy");
    let (mut response, _dummybody) = response.into_parts();

    let ourcookie = if cookiemap.contains_key(&context.cookiename) {
        let value = &cookiemap[&context.cookiename];
        Some(value.to_owned())
    } else {
        None
    };

    let mut user_certs = UserCerts::new();
    if let Some(uc) = ec.user_certs.as_ref() {
        for c in uc {
            user_certs.inner.push(UserCert::HttpsCert(c.to_owned()));
        }
    }

    // A client certificate arriving in a header is an assertion made by whoever is in
    // front of this program, not proof of anything the caller holds. Any client that can
    // open a connection can set this header, and the authorization checks downstream can
    // only compare public fields of a certificate, so trusting it by default hands admin
    // access to the network. It is therefore inert unless the operator opts in, exactly
    // like `RUST_IOT_TRUST_PROXY` does for `x-forwarded-proto`.
    if proxy_cert_header_trusted() {
        let ssls = hdrs.get_all("ssl_client_cert");
        for ssl in ssls {
            use der::DecodePem;
            if let Ok(d) = std::str::from_utf8(ssl.as_bytes()) {
                let ssl = url_escape::decode(d);
                if let Ok(x509) = x509_cert::Certificate::from_pem(ssl.as_bytes()) {
                    user_certs.inner.push(UserCert::ProxyCert(x509));
                }
            }
        }
    }

    #[cfg(feature = "mysql")]
    let mysql = context.pool.as_ref().map(|f| f.get_conn().ok()).flatten();
    #[cfg(not(feature = "mysql"))]
    let mysql = None;
    service::log::debug!("URI IS \"{}\" \"{}\"", rparts.method, rparts.uri);
    let domain = hdrs
        .get("host")
        .map(|h| h.to_str().ok())
        .flatten()
        .unwrap_or_default()
        .to_string();
    // The `Host` header ends up inside generated urls, and the renderer does not escape
    // attribute values, so anything that is not a plausible hostname is dropped rather than
    // carried into the page. A hostname is a fixed and boring character set, so this rejects
    // quotes and angle brackets outright instead of trying to quote them afterwards.
    let domain = if domain.len() <= 253
        && domain
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '-' | ':' | '[' | ']'))
    {
        domain
    } else {
        service::log::warn!("Ignoring a Host header that is not a valid hostname");
        String::new()
    };
    service::log::debug!("Domain host is \"{}\"", domain);
    let domain2 = if let Some((a, _b)) = domain.as_str().split_once(':') {
        a.to_string()
    } else {
        domain.clone()
    };
    let path = rparts.uri.path();
    let proxy = if let Some(p) = context.proxy.get(&domain2) {
        p.to_owned()
    } else {
        String::new()
    };
    let fixed_path = path;

    let cookiename = format!("{}{}", proxy, context.cookiename);

    service::log::info!("Lookup {} on {}{}", fixed_path, domain2, proxy);

    let p = WebPageContext {
        delivery: context.delivery,
        https: ec.https,
        domain,
        page: <std::path::PathBuf as std::str::FromStr>::from_str(fixed_path).unwrap_or_default(),
        post: post_data,
        get: get_map,
        proxy: proxy.clone(),
        logincookie: ourcookie.clone(),
        peer: Some(addr),
        pool: mysql,
        user_certs,
        pki_type: context.settings.pki.clone().into(),
        pki: context.pki.clone(),
    };

    let body = if let Some(fun) = context.dirmap.r.get(fixed_path) {
        fun.call(p).await
    } else {
        let response = hyper::Response::new("dummy");
        let (mut response, _) = response.into_parts();
        // Reject a path that steps out of the root before the filesystem is consulted at
        // all, so that not even the existence of a file outside the content root can be
        // observed through the fallback selection below.
        if std::path::Path::new(fixed_path)
            .components()
            .any(|c| matches!(c, std::path::Component::ParentDir))
        {
            service::log::warn!("Refusing to serve {} outside the content root", fixed_path);
            response.status = StatusCode::NOT_FOUND;
            return Ok(Response::from_parts(
                response,
                http_body_util::Full::new(hyper::body::Bytes::from("missing")),
            ));
        }
        // lookup the fixed path, if it exists use it, otherwise use the path from the static map
        // This means that the static map is a fallback
        let fixed_path = if let Some(a) = context.static_map.get(fixed_path) {
            if std::path::PathBuf::from(context.root.to_owned() + fixed_path).exists() {
                fixed_path.to_string()
            } else {
                a.to_owned()
            }
        } else {
            fixed_path.to_string()
        };
        // The uri path is used verbatim by hyper, which neither normalises dot segments
        // nor rejects them, so `/../../etc/shadow` reaches here intact. Resolve the
        // candidate and refuse anything that lands outside the content root before it
        // touches the filesystem.
        let sys_path = match resolve_static_path(&context.root, &fixed_path) {
            Some(p) => p,
            None => {
                service::log::warn!("Refusing to serve {} outside the content root", fixed_path);
                response.status = StatusCode::NOT_FOUND;
                return Ok(Response::from_parts(
                    response,
                    http_body_util::Full::new(hyper::body::Bytes::from("missing")),
                ));
            }
        };
        let file = tokio::fs::read(sys_path.clone()).await;
        let body = match file {
            Ok(c) => {
                service::log::debug!("File {} loaded", sys_path.display());
                if let Some(ext) = sys_path.extension() {
                    match ext.to_str() {
                        Some("css") => {
                            response.headers.append(
                                "Content-Type",
                                hyper::header::HeaderValue::from_static("text/css"),
                            );
                        }
                        Some("js") => {
                            response.headers.append(
                                "Content-Type",
                                hyper::header::HeaderValue::from_static("text/javascript"),
                            );
                        }
                        Some("wasm") => {
                            response.headers.append(
                                "Content-Type",
                                hyper::header::HeaderValue::from_static("application/wasm"),
                            );
                        }
                        _ => {}
                    }
                }
                let body = hyper::body::Bytes::copy_from_slice(&c);
                http_body_util::Full::new(body)
            }
            Err(_e) => {
                service::log::debug!("File {} missing", sys_path.display());
                response.status = StatusCode::NOT_FOUND;
                http_body_util::Full::new(hyper::body::Bytes::from("missing"))
            }
        };

        let response = hyper::http::Response::from_parts(response, body);

        WebResponse {
            response,
            cookie: p.logincookie,
        }
    };

    //this section expires the cookie if it needs to be deleted
    //and makes the contents empty
    let sent_cookie = match body.cookie {
        Some(ref x) => {
            let testcookie: cookie::CookieBuilder = cookie::Cookie::build((&cookiename, x))
                .http_only(true)
                // The cookie must never travel over the plain http listener, or a
                // downgraded request leaks it.
                .secure(ec.https)
                .path(proxy)
                .same_site(cookie::SameSite::Strict);
            testcookie
        }
        None => {
            let testcookie: cookie::CookieBuilder = cookie::Cookie::build((&cookiename, ""))
                .http_only(true)
                .secure(ec.https)
                .path(proxy)
                .expires(time::OffsetDateTime::UNIX_EPOCH)
                .same_site(cookie::SameSite::Strict);
            testcookie
        }
    };

    if let Ok(h) = hyper::http::header::HeaderValue::from_str(&sent_cookie.to_string()) {
        response.headers.append("Set-Cookie", h);
    }
    // Baseline hardening for every response this server produces. `x-frame-options` matters
    // here because admin authorization can be a browser-held client certificate, which
    // `same-site` cookie rules do not constrain, and `nosniff` stops a stored upload being
    // reinterpreted as script.
    response.headers.append(
        "X-Content-Type-Options",
        hyper::header::HeaderValue::from_static("nosniff"),
    );
    response.headers.append(
        "X-Frame-Options",
        hyper::header::HeaderValue::from_static("DENY"),
    );
    // Certificate and request status urls carry a serial number in the query string. Without
    // this, following an external link from one of those pages would hand the url to a third
    // party in the referrer.
    response.headers.append(
        "Referrer-Policy",
        hyper::header::HeaderValue::from_static("no-referrer"),
    );
    Ok(body.response)
}

pin_project_lite::pin_project! {
    #[derive(Debug)]
    pub struct TokioIo<T> {
        #[pin]
        inner: T,
    }
}

impl<T> TokioIo<T> {
    /// Create a new Self
    pub fn new(inner: T) -> Self {
        Self { inner }
    }
}

impl<T> hyper::rt::Read for TokioIo<T>
where
    T: tokio::io::AsyncRead,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        mut buf: hyper::rt::ReadBufCursor<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        let n = unsafe {
            let mut tbuf = tokio::io::ReadBuf::uninit(buf.as_mut());
            match tokio::io::AsyncRead::poll_read(self.project().inner, cx, &mut tbuf) {
                Poll::Ready(Ok(())) => tbuf.filled().len(),
                other => return other,
            }
        };

        unsafe {
            buf.advance(n);
        }
        Poll::Ready(Ok(()))
    }
}

impl<T> hyper::rt::Write for TokioIo<T>
where
    T: tokio::io::AsyncWrite,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        tokio::io::AsyncWrite::poll_write(self.project().inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_flush(self.project().inner, cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        tokio::io::AsyncWrite::poll_shutdown(self.project().inner, cx)
    }

    fn is_write_vectored(&self) -> bool {
        tokio::io::AsyncWrite::is_write_vectored(&self.inner)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        tokio::io::AsyncWrite::poll_write_vectored(self.project().inner, cx, bufs)
    }
}

impl<T> tokio::io::AsyncRead for TokioIo<T>
where
    T: hyper::rt::Read,
{
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        tbuf: &mut tokio::io::ReadBuf<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        //let init = tbuf.initialized().len();
        let filled = tbuf.filled().len();
        let sub_filled = unsafe {
            let mut buf = hyper::rt::ReadBuf::uninit(tbuf.unfilled_mut());

            match hyper::rt::Read::poll_read(self.project().inner, cx, buf.unfilled()) {
                Poll::Ready(Ok(())) => buf.filled().len(),
                other => return other,
            }
        };

        let n_filled = filled + sub_filled;
        // At least sub_filled bytes had to have been initialized.
        let n_init = sub_filled;
        unsafe {
            tbuf.assume_init(n_init);
            tbuf.set_filled(n_filled);
        }

        Poll::Ready(Ok(()))
    }
}

impl<T> tokio::io::AsyncWrite for TokioIo<T>
where
    T: hyper::rt::Write,
{
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<Result<usize, std::io::Error>> {
        hyper::rt::Write::poll_write(self.project().inner, cx, buf)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<Result<(), std::io::Error>> {
        hyper::rt::Write::poll_flush(self.project().inner, cx)
    }

    fn poll_shutdown(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Result<(), std::io::Error>> {
        hyper::rt::Write::poll_shutdown(self.project().inner, cx)
    }

    fn is_write_vectored(&self) -> bool {
        hyper::rt::Write::is_write_vectored(&self.inner)
    }

    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[std::io::IoSlice<'_>],
    ) -> Poll<Result<usize, std::io::Error>> {
        hyper::rt::Write::poll_write_vectored(self.project().inner, cx, bufs)
    }
}

/// Start an http webserver.
/// # Arguments
/// * hc - The httpcontext that the webserver will run under
/// * port - The port to listen on
/// * tasks: A joinset used to determine if any critical threads have terminated early.
pub async fn http_webserver(
    hc: Arc<HttpContext>,
    port: u16,
    tasks: &mut tokio::task::JoinSet<Result<(), ServiceError>>,
) -> Result<(), ServiceError> {
    // Construct our SocketAddr to listen on...
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| ServiceError::Other(e.to_string()))?;

    let webservice = WebService::new(hc, false, addr, handle);

    tasks.spawn(async move {
        service::log::info!("Rust-iot server is running");

        let (t, mut r) = tokio::sync::mpsc::channel(50);

        let acceptor = async {
            loop {
                let la = listener
                    .accept()
                    .await
                    .map_err(|e| ServiceError::Other(e.to_string()));
                let (stream, addr) = match la {
                    Err(e) => {
                        service::log::error!("Error accepting connection {:?}", e);
                        continue;
                    }
                    Ok(s) => s,
                };
                let io = TokioIo::new(stream);
                // Hand the connection its own peer address, exactly as the https
                // loop below does, so that requests can be audited to a caller.
                let mut svc = webservice.clone();
                svc.addr = addr;
                let _ = t.send((svc, io)).await;
            }
        };

        tokio::pin!(acceptor);

        loop {
            tokio::select! {
                _ = &mut acceptor => { break; }
                Some((svc, io)) = r.recv() => {
                    // One task per connection: a panicking request handler takes that
                    // connection down alone (tokio prints it through the panic hook)
                    // while the listener and every other connection keep serving.
                    tokio::spawn(async move {
                        if let Err(err) = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await
                        {
                            service::log::error!("Error serving connection: {:?}", err);
                        }
                    });
                }
                _ = tokio::signal::ctrl_c() => break,
            }
        }
        Ok(())
    });
    Ok(())
}

pub mod tls;

/// The types of errors that can occur when starting a service within the application
#[derive(Debug)]
pub enum ServiceError {
    /// A general catch-all error type.
    Other(String),
}

impl std::fmt::Display for ServiceError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ServiceError::Other(s) => write!(f, "{}", s),
        }
    }
}

/// Start an https webserver.
/// # Arguments
/// * hc - The httpcontext that the webserver will run under
/// * port - The port to listen on
/// * tls_config - A struct describing how to load the pkcs12 document.
/// * tasks: A joinset used to determine if any critical threads have terminated early.
/// * client_certs - Used to request and verify tls client certificates
/// * require_cert - True when the https should require a client certificate.
pub async fn https_webserver(
    hc: Arc<HttpContext>,
    port: u16,
    https: crate::ca::HttpsCertificate,
    tasks: &mut tokio::task::JoinSet<Result<(), ServiceError>>,
    client_certs: Option<RootCertStore>,
    require_cert: bool,
) -> Result<(), ServiceError> {
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    let cert = tls::load_certificate(&https, client_certs, &hc.pki, require_cert).map_err(|e| {
        service::log::error!("Error loading https certificate {}", e);
        ServiceError::Other(e.to_string())
    })?;

    let acc: tokio_rustls::TlsAcceptor = cert.into();
    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .map_err(|e| ServiceError::Other(e.to_string()))?;

    let webservice = WebService::new(hc, true, addr, handle);

    tasks.spawn(async move {
        service::log::info!("Rust-iot https server is running");

        let (t, mut r) = tokio::sync::mpsc::channel(50);

        let acceptor = async {
            loop {
                let la = listener
                    .accept()
                    .await
                    .map_err(|e| ServiceError::Other(e.to_string()));
                let (stream, addr) = match la {
                    Err(e) => {
                        service::log::error!("Error accepting connection {:?}", e);
                        continue;
                    }
                    Ok(s) => s,
                };

                let stream = acc.accept(stream).await;
                let mut stream = match stream {
                    Err(e) => {
                        service::log::error!("Error accepting tls stream: {:?}", e);
                        continue;
                    }
                    Ok(s) => s,
                };
                let (_a, b) = stream.get_mut();
                let mut svc = webservice.clone();
                svc.addr = addr;
                let cert = b.peer_certificates();
                let sn = b.server_name();
                service::log::info!("Server name is {:?}", sn);
                let certs = cert.map(|cder| {
                    let certs: Vec<x509_cert::certificate::Certificate> = cder
                        .iter()
                        .filter_map(|c| {
                            use der::Decode;
                            x509_cert::Certificate::from_der(c).ok()
                        })
                        .collect();
                    certs
                });
                svc.user_certs = Arc::new(certs);
                let io = TokioIo::new(stream);
                let _ = t.send((svc, io)).await;
            }
        };

        tokio::pin!(acceptor);

        loop {
            tokio::select! {
                _ = &mut acceptor => { break; }
                Some((svc, io)) = r.recv() => {
                    // One task per connection: a panicking request handler takes that
                    // connection down alone (tokio prints it through the panic hook)
                    // while the listener and every other connection keep serving.
                    tokio::spawn(async move {
                        if let Err(err) = hyper::server::conn::http1::Builder::new()
                            .serve_connection(io, svc)
                            .await
                        {
                            service::log::error!("Error serving connection: {:?}", err);
                        }
                    });
                }
                _ = tokio::signal::ctrl_c() => break,
                else => break,
            }
        }
        Ok(())
    });

    Ok(())
}
