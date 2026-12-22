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

**State changing requests**

Authorization here is a client certificate, which is an ambient credential that a page on some other site can make a
browser offer again. Every endpoint that changes the state of an authority - signing or rejecting a request, revoking
a certificate, installing an applet, downloading the admin certificate - therefore has to show where it came from:

- A request that says which site it started at is refused unless that site is this one. Browsers send `Sec-Fetch-Site`
  on every request and script cannot forge it; `Origin` is used as the fallback for requests that lack it.
- A request carrying neither is treated as a non browser client. The android application, the card tooling and command
  line tools present their own certificate to make their own request, which is not something an attacker can induce
  from a page, so they continue to work.

This stops a foreign site driving a visitor's browser. It does not stop an attacker who already controls a same site
origin, so treat the pages as trusted code and keep any injected script out of them.

**Protecting the configuration**

The configuration holds the hsm pins, the database password and the admin access password, so it is stored encrypted.
The key that encrypts it is either sealed by tpm2 hardware or, where there is no tpm, kept in a credentials file beside
it.

- `RUST_IOT_MASTER_KEY_FILE` - the name of a file holding the master secret the sealed key is bound to. It defaults to
  `/etc/rust-iot/master.key`, which must be readable only by its owner (mode `0600`); a file any other account could
  read is refused rather than used, because then the binding protects nothing.

  The secret is what stands between the authority and the rest of the machine. Without it the sealed key is recoverable
  by anything that can talk to the tpm, and `/dev/tpmrm0` is readable by every member of the `tss` group: the parent
  key is a deterministic primary derived from the owner hierarchy, so it is not a secret, and the authorization value
  derived from the master secret is the only thing a second account on the host does not already have.

  There is deliberately no `RUST_IOT_MASTER_KEY` environment variable. An environment variable is readable through
  `/proc/<pid>/environ` by every other process running as the same uid, is inherited by every child process the service
  starts, and ends up copied into unit files, container images, `docker inspect` output and support bundles. A path
  leaks none of that:

  ```sh
  head -c 32 /dev/urandom | base64 > /etc/rust-iot/master.key
  chmod 0600 /etc/rust-iot/master.key
  chown root:rust-iot /etc/rust-iot/master.key
  ```

  For systemd, `LoadCredential=masterkey=/etc/rust-iot/master.key` is better still: it hands the file to the service
  on an unlinked temporary path in private memory rather than a path on disk.

- `RUST_IOT_ALLOW_TPM_ONLY_SEAL` - accept sealing against the hardware alone. Set it deliberately on a single tenant
  host; the build warns loudly when it is used and the sealed file records that no secret is required.
- `RUST_IOT_TPM2_TCTI` - which tpm to talk to, for a simulator or a non default node. Because this selects the hardware
  a sealed key is bound to, naming a tpm on **another machine** also needs `RUST_IOT_ALLOW_REMOTE_TCTI` set. Two
  reasons: the sealing happens on hardware somebody else runs, and the master secret authorization value is presented
  in a tpm2 password session, which carries it in the clear. A simulator on the loopback interface needs neither.
- A machine with **no** tpm can still be built, and says so. A machine where a tpm is **present but fails** to
  initialise now stops the build instead of quietly writing an unprotected key - so a locked owner hierarchy, a tcti
  that will not load, or a resource exhaustion shows up as an error rather than as a configuration that looks tpm
  protected and is not.

**Where the master secret comes from at start up**

In order, and the first one that yields a secret wins:

1. **The file** named by `RUST_IOT_MASTER_KEY_FILE`, defaulting to `/etc/rust-iot/master.key`. This is the unattended
   route, and the only route that survives a reboot nobody is watching.
2. **A prompt**, over whichever channel can reach a human:
   - **The terminal** attached to the process, if it has one. Asked on `/dev/tty` with the echo off, so a service
     started with `StandardInput=tty` and `TTYPath=/dev/console` is answered at the system console.
   - **Linux: the systemd password queue** (`systemd-ask-password`). The question is answered at the console by
     `systemd-ask-password-console.service`, by Plymouth during early boot, or by any operator who logs in and runs
     `systemd-tty-ask-password-agent --query`. This is what makes a headless machine promptable: nobody needs a shell
     on it, and nobody needs to be there at the moment it starts.
   - **macOS: a credential dialog** on the desktop of whoever owns `/dev/console`, shown through `osascript` with
     `with hidden answer`. A daemon running as root is not in that graphical session, so it is bridged with
     `launchctl asuser <console uid>`.
   - **Windows: a credential dialog** through PowerShell's `Get-Credential`, which displays the operating system's own
     prompt. A Windows **service** runs in session 0, which has no desktop, so there is nothing to show it on: a
     service on Windows must use the file.
3. **Otherwise it fails**, naming both routes above. It does not quietly continue with a weaker key, and it does not
   wait forever - an unanswered dialog or queue is given up on after two minutes.

Requiring the secret with nobody to supply it is a deliberate trade: a machine that cannot reach a human and has no key
file stays down rather than coming up with the authority unprotected. For a certificate authority this is usually the
right answer, but remember this is the same process that answers OCSP, so an unattended reboot of a hosted CA will take
the responder down with it until someone types the secret. Put the key file on the hosts that have to start themselves.

Prompting is only offered while **building** a configuration when a terminal is attached, and never through the console
queue or a dialog: a script driving the build gets "nobody offered a secret", which the build then refuses unless
`RUST_IOT_ALLOW_TPM_ONLY_SEAL` was set, rather than hanging waiting for an answer that will never come.

**Upgrading an existing tpm protected installation**

Two on disk changes came with the work above. Both leave older installations working, and both are fixed by rebuilding
the configuration on the machine that hosts the authority.

- New sealed keys are stretched with a random per deployment salt, written beside the sealed key as
  `<name>-password.salt`. It is not a secret, but the service cannot derive the authorization value without it, so a
  configuration produced by the wizard now ships that file next to `<name>-password.bin`. An installation with no salt
  file is still opened the way it was sealed, and says so at start up.
- The master secret is read from a file or from a prompt, never from `RUST_IOT_MASTER_KEY`, so a unit or script that
  exported the old variable needs to write its contents to `/etc/rust-iot/master.key` (mode `0600`) and set
  `RUST_IOT_MASTER_KEY_FILE` instead, or delete the variable and be asked at each start.

***Linux***

Systemd is used for the service manager. journalctl -u rust-iot-{name} can be used to get the output of the service. systemctl (stop|start|restart) can be used to manage the service.

The unit this program writes for itself carries only `User=`, `WorkingDirectory=` and `ExecStart=`, so a service that
prompts on its console rather than reading a key file needs a drop-in to give it one:

```sh
systemctl edit rust-iot-{name}
```

```ini
[Service]
# Ask at the system console rather than failing for want of a terminal.
StandardInput=tty
TTYPath=/dev/console
TTYReset=yes
```

The unit is `Type=simple`, so systemd counts the service as started the moment it execs and will not time out a start
that is waiting on an operator. The wait is bounded in the program instead: two minutes per attempt, then the start
fails with both routes named in the log. Prefer the password queue on a headless host, because then the question can
be answered by whoever is around rather than holding the start open.

Without `StandardInput=tty` the question goes to the systemd password queue instead, which is answered by
`systemctl start` from a login session running `systemd-tty-ask-password-agent --query`, or at the console if
`systemd-ask-password-console.service` is running.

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
- [ ] Verify tpm code on real hardware. ci has a job that builds with the `tpm2` feature and
      drives the sealing and unsealing tests against a software tpm (`swtpm` on the loopback
      interface, through `scripts/test-tpm2.sh`), so the tcti is no longer hardcoded to
      `/dev/tpmrm0`. What a simulator cannot show is how the parts behave against a real
      part: the sealed payload limit, dictionary attack lockout timings, and owner hierarchy
      behaviour. `src/construct.rs` also has a `todo!()` for the extended configuration that
      sits in front of the tpm sealing code.
- [ ] Bind the sealed configuration key to more than an auth value. `Tpm2::seal` builds no
      auth policy, so nothing ties release of the key to the state the machine booted in, and
      the parent is a deterministic primary key off the owner hierarchy, which every user of
      `/dev/tpmrm0` can derive. The master secret is therefore the only thing separating the
      authority from another account on the host. A policy over a signed assertion (PCR values,
      or a dedicated auth policy the service alone knows) would make reachability of the tpm
      insufficient on its own.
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
- [ ] Close out the windows only security work, which cannot be done from a linux host. Nothing
      under `#[cfg(windows)]` or `#[cfg(target_family = "windows")]` is even type checked by a
      linux `cargo check`, so these need a real windows machine to compile, apply and test.
      1. Secret files get no dacl. `utility::create_private_file` applies `mode(0o600)` only
         under `#[cfg(unix)]`, and the windows arm of `OwnerOptions::set_owner`
         (`ca::ca_common`) computes its rwx bits and then discards them: only the owner-write
         flag reaches `permissions.set_readonly`, and the single `SetNamedSecurityInfoW` call
         passes `OWNER_SECURITY_INFORMATION`, never `DACL_SECURITY_INFORMATION`. Changing the
         owner neither grants nor restricts access, so the file keeps whatever the directory
         grants. `hsm2::Ssm::write_key` has the same gap. On windows the default configuration
         path is the current directory, so `rust-iot-construct` writes `{name}-credentials.bin`
         (the configuration encryption key in the clear), `{name}-config.toml`,
         `{name}-password.bin`, the pkcs#12 and the ssm key files into a folder that normally
         inherits `Users:(OI)(CI)RX`. An unprivileged local account can then read the key,
         decrypt the configuration and lift the hsm so pin, the user pin, the database password
         and the admin access password: full authority compromise. Fix by building an explicit
         `EXPLICIT_ACCESS_W` list (service account, `SYSTEM`, `BUILTIN\Administrators`) and
         applying it with `DACL_SECURITY_INFORMATION`, or better by setting the descriptor in
         the `SECURITY_ATTRIBUTES` handed to the create call so there is no window between
         creation and protection (`windows-acl` is already a dependency). Add a start up check
         that reports a world readable credentials file.
      2. Verify the token privilege handling. `TokenPrivilegesEnabled::new` (duplicated in
         `utility` and `ca::windows_privilege`) had its success test inverted, which is fixed,
         but that fix is unverified by any compiler. While on the machine: check for
         `ERROR_NOT_ALL_ASSIGNED` after `AdjustTokenPrivileges`, request `TOKEN_QUERY` and
         `TOKEN_ADJUST_PRIVILEGES`, capture `PreviousState` instead of passing `NULL` (it is
         always an empty `Vec` today), and restore the previous state in a `Drop` so elevated
         runs do not hold `SeRestorePrivilege`, which bypasses every file acl, for their whole
         lifetime.
      3. Authenticate the local ipc in `windows::root`. The unprivileged gui binds a listener
         at a `tempfile::NamedTempFile` path that it deletes first, accepts one connection and
         immediately writes the bincode serialized answers to whoever called. The elevated child
         inherits the caller's environment, including `RUST_IOT_TPM2_TCTI`, so whoever wins the
         race to `accept()` also gets the pins and passwords in the answers. Reading them is no
         longer the same as reading the master secret, which now comes from a file rather than
         the environment, but the answers alone are enough to deploy an authority. Bind the
         endpoint inside a private directory, verify the peer sid or pid after accept, and
         exchange a one time nonce before releasing secrets.
      4. Bound the allocation in `smartcard_windows::smartcard_root`, which sizes a `Vec` from
         a `u32` length prefix read off a local socket.

## Production readiness roadmap (it audit, 2026-12)

Findings from reviewing this repository as the operator of a production certificate authority.
Items marked done were fixed in the audit pass itself; the rest are the punch list, ordered by risk.

**Done in this pass**

- [x] License added: `LICENSE-MIT` plus `license = "MIT"` in `Cargo.toml`. Consider upgrading to
      dual MIT/Apache-2.0 (patent grant) and generating third-party notices with `cargo-about`
      before shipping anything.
- [x] `SECURITY.md` and `.github/dependabot.yml` added.
- [x] `hsm_ecdsa.sh` and `hsm.md` read PINs from `HSM_PIN` / `HSM_SO_PIN` in the environment
      instead of embedding them. *The values that were committed still must be rotated, and the
      android keystore password in `MainActivity.java` too - see next section.*
- [x] `.gitignore` now covers the files that sat untracked-but-committable: `*.bin`, `/certs`,
      `*.cgi`, `nfc-desfire/nfc_key*.txt`, `testing/`, `*.sqlite*`, `answers-ca.toml`,
      `answers-pki.txt`, `home.uglyoldbob.com.conf`, coverage and scratch outputs.
      Working-tree key stores were `chmod 600`'d.
- [x] CI triggers on the active `android` branch (it previously fired only on `master`, which
      is 148 commits behind, so no push ever ran it). A `quality` job gates `cargo fmt`, clippy,
      and `cargo deny` (new `deny.toml`); clippy and advisories start `continue-on-error: true`
      until the existing backlog is triaged.
- [x] The `.deb` installs web content `644` instead of `600`, so a non-root service can read it.

**Secrets and history**

- [ ] Rotate, then history-scrub (`git filter-repo` + force push + fresh clones) every credential
      that was ever committed: the android keystore password (`MainActivity.java:177,209`), the
      SoftHSM pins formerly in `hsm_ecdsa.sh` / `hsm.md`, and the throwaway `RUST_IOT_MASTER_KEY`
      documented in `.cargo/config.toml` - any configuration sealed against that old value must be
      re-sealed and re-issued, not just edited away.
- [ ] Move key stores out of the working tree entirely (`https.p12`, `private.ec.key`, `cafiles/`,
      `testing/tokens/`). Re-export every PKCS#12 with at least 600 000 PBKDF2 iterations; the
      ones in the tree were written with 2 048.

**CI and releases**

- [ ] Promote `android` to the default branch, merge it to `master`, then prune the stale branches
      (`asdf`, `pkcs12`, `rustls`, `exp1`/`exp2`, `windows`, …) and re-drop `android` from the
      workflow triggers. Enable branch protection and required status checks in the GitHub settings
      (not verifiable from the repository).
- [ ] Flip `continue-on-error` on clippy and `cargo deny check advisories` once green, and keep
      Dependabot merges current.
- [ ] Add a `windows-latest` job: nothing under `#[cfg(windows)]` is even type checked today, which
      directly undermines the windows items in the list above.
- [ ] Tag releases and produce actual artifacts: versioned builds, checksums, signing, and a
      `cargo-deb` job so `[package.metadata.deb]` stops being dead configuration.
- [ ] CI should offer a MySQL service container or `#[ignore]` the mysql-dependent tests; include
      `--features tpm2` in the coverage run (uploaded coverage currently excludes it).

**Supply chain**

- [ ] Replace personal git dependencies (`cgi`, `card`, `cert-common`, `html`, `ocsp`, `runas`,
      and `rcgen` tracking the moving branch `attributes`) with immutable tags or crates.io
      releases - or `cargo vendor` plus `cargo vet`. None of them carry checksums; today the lock
      file is the only thing pinning them.
- [ ] Pin the toolchain (`channel = "nightly"` -> a dated nightly), pin CI apt packages and the
      `wasm-pack`/`cargo-llvm-cov` versions, and add `distributionSha256Sum` to the gradle wrapper.
- [ ] Pick one canonical Dockerfile (the tracked one builds nothing and is based on EOL
      `ubuntu:bionic`; `Dockerfile2`/`Dockerfile3` are untracked experiments) and make it actually
      build the binaries.
- [ ] Legal review and re-homing for `nfc-desfire/libs/NxpNfcAndroidLib-release-protected.aar`:
      an obfuscated closed-source binary in git history. Pin it by SHA-256 in an artifact store.
- [ ] `build.rs` must fail when `wasm-pack` fails (the `panic!` is commented out) - today a failed
      build packages whatever `.wasm` the previous run left behind - and use `npm ci` in `js/`.

**Operations**

- [ ] Test hygiene finding (2026-12-22): a killed run of `tests/ca` leaves its
      `rust-iot --shutdown` child alive (`TheServer::drop` never runs under SIGKILL),
      and that orphan keeps ports 3000/3001 bound. Every later suite then fails
      misleadingly (`Address already in use` -> ~9 minute poll timeouts; `build_pki`
      follows as a `PoisonError` collateral). Worth hardening: give the test server a
      distinct port per test rather than the fixed 3000/3001 from the answers, and/or a
      CI step that `pkill -f 'rust-iot --'` between jobs.
- [ ] Audit trail: state-changing CA actions (issue, reject, revoke, admin download) must emit
      durable structured records - timestamp, client certificate subject, peer address, action,
      serial, result. The peer address is discarded (`WebServer::_addr`) and revocation logs
      nothing at all. This is the single biggest compliance gap.
- [ ] A `/health` endpoint (liveness, database reachability, TLS certificate days remaining) so
      load balancers and monitoring have something to poll.
- [ ] The generated systemd unit has no `Restart=`; one listener failure ends the service. Add
      `Restart=on-failure` via a drop-in (or upstream in the `service` crate) and fix the log line
      that reports an **http** listener failure as "https web server errored".
- [ ] Database: add a `schema_version` table and a migration runner before any future schema
      change ships; issuance is not wrapped in a transaction today.
- [ ] `rust-iot-destroy` deletes the database, sealed keys and master-key-adjacent files with no
      backup step and `let _ =` on failures. Refuse to proceed without a verified dump, and add
      `--dry-run`.
- [ ] Runbook sections for: backup/restore (a TPM-sealed configuration is **not** portable to
      another host - say so next to the backup steps), upgrade procedure, master key rotation,
      lost-TPM recovery, HSM PIN change, port/firewall list, and NTP requirements.
- [x] The tpm2 build prefix moved from `target/tss-prefix` to `tss-prefix` at the checkout
      root (gitignored): it lives outside cargo's output directory now, so `cargo clean`
      no longer takes it away and kills the next `cargo test --all-features` with the
      `tss-esapi-sys` probe error (`The tpm2-tss installation path TPM2_TSS_PATH specifies
      an existing directory (...)`). `.cargo/config.toml(.example)`, both tpm2 scripts and
      the ci workflow all name the same location; rebuild after loss with
      `scripts/build-tpm2-tss.sh`. Running the hardware tests needs a tpm or a simulator:
      `sudo apt-get install swtpm libtpms0`, start `swtpm socket --tpm2` on port 2321 as
      the tpm2 ci job does, then `RUST_IOT_TPM2_TCTI=swtpm:host=localhost,port=2321
      scripts/test-tpm2.sh` (or use real hardware, which passes 77/77 as of 2026-12-22).
- [ ] Do not install the service as root by default; a typo'd service account currently dies on
      `User::from_name(&u).unwrap().unwrap()` with no useful message.

**Android**

- [ ] Per-install keystore password instead of the compiled-in constant; drop `jcenter()`; replace
      end-of-life spongycastle with maintained BouncyCastle; add a release `signingConfig` fed from
      CI secrets; raise `targetSdk`; pin `junit:4.+`.
