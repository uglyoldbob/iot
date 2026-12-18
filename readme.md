This software is a multiplatform identity manager and (eventually) iot manager.

It uses a trusted platform module (if available) to protect the program configuration (it contains passwords).

**General Usage**

The general purpose is to mange x.509 and ssh certificates for devices and end-users. Each certificate type needs it own certificate authority. Multiple certificate authorities may exist on a single installation. Certificate authorities may exist on other servers. A pki instance brings all of them together for a unified user experience.

# General order of setup for additional certificate authorities added after the initial setup is done.

1. 
2. 

**Setup**

General setup will include running rust-iot-construct or rust-iot-construct-gui. rust-iot-construct-gui will call rust-iot-construct as a root or admin process, prompting for admin access. rust-iot-construct must be run as root or admin from a terminal, supplying command line arguments and input as required.

The construct program will setup a service on your machine so that the main program can run automatically on system boot and be managed with relative ease on your system.

**Web based construction**

`rust-iot-cgi-construct` runs the same configuration wizard as a web page, for an operator who would rather not work at the server console. It collects the hardware security module pins and the admin credentials, and its final response is a download containing the encrypted configuration *and the file that unlocks it*, so it is locked down hard:

- It answers nothing at all until `RUST_IOT_ALLOW_CONSTRUCT_CGI` is set to a true value. A copy sitting in a `cgi-bin` is inert.
- It refuses any request that did not arrive over tls. Detection uses the common gateway interface `HTTPS` variable, which Apache provides with `SSLOptions +StdEnvVars` and nginx provides with `fastcgi_param HTTPS on;`. `X-Forwarded-Proto` is ignored unless you also set `RUST_IOT_TRUST_PROXY`, because a client can send that header over plain http; set it only when a tls terminating proxy in front of this program owns the value.
- The first request that changes anything must carry a bootstrap token, which proves access to the machine as root. Create it with:

      head -c 32 /dev/urandom | base64 > /etc/rust-iot/construct.token
      chown root:www-data /etc/rust-iot/construct.token
      chmod 0640 /etc/rust-iot/construct.token

  The location can be moved with `RUST_IOT_CONSTRUCT_TOKEN_FILE`. `RUST_IOT_CONSTRUCT_TOKEN` also works but is weaker, since every other process running as the web server user can read it out of `/proc/<pid>/environ`. Five wrong tokens lock an address out for fifteen minutes.
- Wizard state lives on the server in a `0600` file, not in a form field. Sessions last ten minutes, one may run per client address, and they are destroyed when the bundle is produced. The directory defaults to `/run/rust-iot-construct` (tmpfs, so the collected secrets never reach a disk that might be backed up) and can be moved with `RUST_IOT_CONSTRUCT_STATE_DIR`.
- Every step must carry the session's anti-forgery token, and every response forbids caching, framing and mime sniffing. `RUST_IOT_CONSTRUCT_HSTS` additionally sends `strict-transport-security`; set it only if this endpoint has the host to itself, since that header is a year long promise about the whole host.

Because the sealed configuration key can only be unsealed by the tpm that sealed it, the wizard shows which hardware the result will be bound to before it produces anything. To build a configuration for a different machine, run the tool on that machine.

Two deployment steps remain yours: listen for tls on this location only, and redirect plain http to it at the listener so there is one code path. Both belong at the vhost rather than in this program, which can only reject what reaches it.

***Client certificates behind a reverse proxy***

The dedicated server authenticates operators and customers from the client certificate presented during the tls
handshake, which the rustls layer verifies against the authorities configured as client certifiers. A reverse proxy
that terminates tls on behalf of this program cannot pass that proof along, because a header carries no evidence that
the sender holds the private key. It can forward the certificate it verified in the `ssl_client_cert` request header,
and the server will read it **only** when you set:

      RUST_IOT_TRUST_PROXY_CLIENT_CERT=on

The endpoint is inert without it, so a copy of this server reachable from a network cannot be handed admin identity by
crafting a header. When you do enable it, the proxy is the authority on who the caller is, and the setup has to hold
that promise:

- The proxy must overwrite, never append, `ssl_client_cert`, so a real client cannot supply its own value.
- This program must be reachable only from that proxy. Anyone who can open a connection directly is trusting the
  proxy's judgement without the proxy being in the path.
- Prefer terminating tls with client verification on this program (`https.require_certificate`) where you can, and use
  the header only when the architecture forces the extra hop.

***Linux***

Systemd is used for the service manager. journalctl -u rust-iot-{name} can be used to get the output of the service. systemctl (stop|start|restart) rust-iot-{name} can be used to manage the service.

***Windows***

services.msc can be used to manage the services for the system in general. The service will be named rust-iot-{name}. Service messages can be found with the event viewer.

Helpful openssl commands see [openssl](openssl.md)

**Smartcard simulation**

* https://github.com/OpenSC/OpenSC/wiki/Smart-Card-Simulation

**Running on docker to get a lower glibc requirement**

* docker build -t rustbuild .

* docker run -v $PWD:/volume -it rustbuild

* cargo build (as normal)

**List of future changes**

- [x] Add more configuration to the client certificate verifier, allowing ca to be something besides self.
- [x] Receive user certs with the SSL_CLIENT_CERT html header for proxy setups.
- [x] Fix ocsp responder.
- [x] Implement pki object containing a vector of ca.
- [x] Allows the https client cert verifier to require a cert, useful for proxied setups.
- [x] Fix tpm code on windows.
- [x] Only use tpm2 if it is detected.
- [x] Add ability to create example reverse proxy setups for common reverse proxies.
- [x] Remove the filesystem backend
- [x] Redo how the ca pages are mapped to urls, to allow for proxying in a better fashion once pki is expanded.
- [x] Enable using systemd to start the service.
- [x] Add a gui configuration tool for building an instance.
- [x] Update print statements to use a custom logging crate
- [x] Allow selecting the certificate type when building a root ca.
- [x] Implement keygen on client side with rust wasm instead of javscript.
- [x] Implement code in wasm to construct p12 certificate for user.
- [x] Add code for windows service on the windows platform.
- [x] Add ability to set debug level of system.
- [x] Remove rsa-sha1 from the list of supported certificate/signature types.
- [x] Switch over from javascript to wasm for key generation fully.
- [x] Add capability of generating the https certificate with one of the certificate authorities during ca generation.
- [x] Add capability of reading construct response to construct-gui.
- [x] Allow no tpm2 with the answers data
- [x] Check for presence of tpm2 asap in construction.
- [x] Implement HSM for certificate operations with pkcs11 api
- [x] Add smart card simulation using jCardSim for testing and development
- [x] Add comprehensive certificate writing and testing for virtual smartcards
- [ ] Implement the remote certificate authority support. Every `todo!()` left in the
      `PkiInstance::Pki` arms and the `LocalOrRemoteCa::Remote` arms is the same piece of
      work: talk to a ca running on another server instead of panicking. The old
      "implement code where todo statements exist" item is really this item, plus the
      desfire applet templates in `src/applets/desfire/templates.rs`.
- [ ] Allow ca to be intermediate or root. The https path is implemented (the
      `inferior_to` setting makes the superior sign the intermediate root certificate).
      Still needed: a way to set `inferior_to` during construction, and intermediate
      generation for ssh authorities.
- [x] Add links to a privacy page on each content page. The page is generated from the
      `general.privacy` configuration (`organization`, `contact`, `retention`,
      `lawful_basis`, `complaint`) so the operator details come from the instance, and the
      sections that describe what the program itself records are always present. It is served
      at `ca/privacy.rs`, at `/pki/privacy.rs`, and as the `privacy` cgi action, and is linked
      from the pki landing page, both dashboard sidebars and the certificate request form.
- [ ] Make site look better. The dashboard, the main page and the request pages have been
      rebuilt; this is now a page by page judgement call rather than a single task.
- [x] Make site mobile friendly. `content/css/ca-mobile.css` is loaded under 640px. The
      proxied url `/pki/{name}/css/ca-mobile.css` used to be mapped to the desktop
      stylesheet, which is fixed.
- [ ] Verify tpm code works as intended. The runners have no tpm2 hardware, and while ci
      builds with `--all-features`, it runs `cargo test` with the default features, so the
      hardware bodies in `tests/tpm2.rs` are compiled out and never run. `tpm2_path()` is
      hardcoded to `/dev/tpmrm0`, so covering this in ci means making the tcti configurable
      and driving a software tpm (the workflow already installs `libtpms` and
      `libtss2-tcti-libtpms`), otherwise it has to be verified by hand on a real machine.
      `src/construct.rs` also has a `todo!()` for the extended configuration that sits in
      front of the tpm sealing code.
- [ ] Create indexing program for large proxied setups. Probably obsolete: the `/pki`
      landing page already lists every authority, and the `proxy` prefix handling builds
      the correct urls for a reverse proxy. Worth confirming against a real large setup
      before building anything.
- [x] Feature gate the mysql backend.
- [ ] Feature gate the sqlite backend. Not done on purpose: the filesystem backend was
      removed, so sqlite is the only backend a certificate authority or an applet can
      actually store data in, and turning it off leaves nothing usable. It also requires
      gating the whole applet subsystem, because `enum_dispatch` matches on `&self` and a
      reference to a zero variant enum is still inhabited.
- [x] Add more database backends, feature gated. Mysql is the second backend.
- [x] Add certificate viewer for users. `ca/view_cert.rs` renders a certificate and its
      status, for both https and ssh authorities. The remote ca arms are still `todo!()`.
- [ ] Add a method for adding more ca entities after construction has occurred. The
      `PkiConfigurationEnum::AddedCa` variant is threaded through the routing, the
      configuration and the destroy path, but nothing creates one yet. What is missing is a
      construction mode that loads an existing configuration, prompts for one new
      authority, initialises its storage and writes the configuration back.
- [x] Add ssh certificate operations. Keys are generated in wasm, requests are stored and
      listed, an authority signs them, and rejections are persisted to the ssh request table
      and shown to the requester. Previously signing was unimplemented, so an ssh authority
      could not issue anything.
- [x] Implement paging operations for certificate lists.
