# Enterprise / corporate Android: proposed upgrade plan

**Status: proposal only. No work in this document has been started.**

This is the plan of attack for growing `rust-iot` from a self-hosted PKI /
credential-provisioning authority into something that can manage a corporate
Android fleet. It is deliberately a *plan*, not an implementation: every phase
names the files it would touch, the decisions it forces, and the gate that says
it is finished. The security model stays in `readme.md`; the open punch list
stays in the roadmap at the bottom of `readme.md`; day-to-day operations stay in
`runbook.md`. This file only adds the Android-fleet direction and cross-links to
those.

## 1. The fork in the road

"Manage enterprise Android devices" is two different products wearing the same
name, and they are not both worth building at once.

1. **The identity / enrollment half** — issue per-device and per-user
   certificates (Wi-Fi EAP-TLS, VPN, zero-trust client auth), prove a device is
   a real corporate device, bind it to an owner, revoke it. rust-iot is already
   80% of this, and it is the part enterprises actually *want* self-hosted (they
   dislike cloud-only CAs in a commercial MDM). High value, modest surface, and
   almost every line lands on top of existing subsystems.
2. **The management / policy half** — enforce password rules, app allow/deny,
   work-profile separation, kiosk, remote wipe, compliance, inventory. The
   enforcement point lives in **Google's Android Enterprise platform** and cannot
   be self-hosted. The honest version of this is a *thin* DPC plus Google's
   Android Management API, not a from-scratch MDM.

**Decision this plan assumes (confirm before Phase 3):** build the identity half
first and completely; treat the management half as "drive Google's Android
Management API from the Rust server with a minimal DPC," and only if a real
customer needs it. Do not reimplement `DevicePolicyManager` policy semantics that
Google already enforces.

```mermaid
graph TD
    A[rust-iot today: CA + PKI + credential issuance] --> B[Phase 1-2: SCEP/CMP + device identity store]
    B --> C[Phase 4: Android Key Attestation trust gate]
    C --> D[identity backend for ANY MDM or a thin DPC]
    D --> E[Phase 3: thin DPC + Google Android Management API]
    E --> F[full corporate fleet: certs + policy + inventory + wipe]
```

## 2. Guiding principles

- **Leverage, don't fork.** New enrollment paths are extra *handlers* beside
  `register_android.rs`, new *tables* beside the certificate tables, new *CGI
  actions* beside the existing ones — not a parallel application.
- **Keep the private key on the device.** The WASM client keygen and the
  `AndroidKeyStore`-wrapped non-exportable keys in `nfc-desfire` are the model.
  A fleet DPC never ships a key to the server; it ships a request.
- **Stay self-hosted where it matters, depend on Google only where forced.** The
  CA, issuance, revocation, identity store, audit and policy *definition* are
  ours. The policy *enforcement* and *zero-touch* are Google's, and we say so
  rather than pretending otherwise.
- **Every fleet action is auditable.** Reuse `Ca::audit_record` and extend its
  actor, never bypass it.
- **Fail closed, like the authority already does.** A device that cannot prove
  who it is gets nothing, as `nfc-desfire`'s approved-authority list already
  enforces.

## 3. Current-state inventory (what already transfers)

Verified against the tree, so the phases below can cite real seams:

| Capability | Where | Fleet need it serves |
|---|---|---|
| x.509 + SSH CAs, issue/reject/revoke, paging, search | `src/ca/mod.rs` (`ca_sign_request`, `ca_revoke_certificate`, …) | Per-device / per-user cert issuance + lifecycle |
| Client-certificate auth (rustls, configurable client certifiers, proxy-header opt-in) | `src/webserver/tls.rs`, `src/webserver/mod.rs` | mTLS to the fleet API; renewals re-present the existing device cert |
| **Non-browser clients are already first-class** | `readme.md` "State changing requests"; `utility::is_mutating_url`/`cross_site_state_change` | A DPC/MDM agent (no `Sec-Fetch-Site`) authenticates by cert, exactly like the Android app today |
| Existing Android enrollment flow: POST CSR, poll by serial | `src/ca/mod.rs:298` `ca_register_android`; `src/cgi.rs:266` `register_android` | Precedent + reusable plumbing for a fleet agent |
| CSR public-key/signature policy check | `csr_policy_check`, `public_key_readable`, `signature_readable` | Where an Android **Key Attestation** check attaches |
| WASM client-side keygen + PKCS#12 assembly | `js/`, roadmap L233-234 | Keys never leave the device; user p12 export |
| AndroidKeyStore-wrapped non-exportable device key + CSR→validate→install + TOFU | `nfc-desfire/src/android_nfc/{keystore,certificate}.rs` | The hardest mobile-identity primitive, already works |
| Deep-link enrollment (`registerscheme:`) | `nfc-desfire/` | Seed for QR `afw#…` / NFC provisioning intents |
| OCSP responder, audit table, `/health`, `schema_version` + `migrate()` | `src/ca/mod.rs`, `ca_common.rs` `CaCertificateStorage` | Cert status for devices, compliance records, schema growth |
| Vendored `cms`, `crmf`, `pkcs7`, `pkcs12`, `x509-ocsp`, `cmpv2` | `formats/` | **SCEP = CMS/PKCS#7; CMP = RFC 4210.** The crypto data-structures are already in-tree (currently unused by the main crate — `grep 'cms::' src/` is empty) |
| 8 MiB body ceiling | `src/webserver/mod.rs:373` `MAX_REQUEST_BODY` | Already large enough for PKCS#7 SCEP envelopes — no change needed |

**Bottom line:** the cryptographic and enrollment substrate for a corporate
Android fleet is present. What is missing is (a) a standards-based enrollment
protocol the Android platform speaks natively, (b) a device-identity + lifecycle
store, (c) a hardware trust gate (Android Key Attestation), and (d) if and only
if the management half is wanted, a thin DPC and Google API integration.

## 4. Non-negotiable external dependencies

These cannot be self-hosted; they gate Phase 3 (and partly Phase 4 for the
Google attestation root):

- A **Google Cloud project + service account** with an **Android Enterprise**
  registered, for the Android Management API (`androidmanagement/v1`) and the
  Android Device Management APIs.
- **FCM** for agent wake-ups (or accept polling-only: works self-hosted, costs
  battery and latency).
- **Pub/Sub** for server-side device-state notifications from Google.
- **Android Zero-touch**: needs Google-partner registration and hardware bought
  through a participating reseller. Cannot be bypassed; QR/NFC enrollment is the
  fallback for devices you don't control at purchase.
- A **release signing key** and Play availability for the DPC APK (today's
  `android/` app has no `signingConfig` — see `readme.md` Android section).

## 5. Phase 0 — pre-flight gates (do not skip)

A fleet makes every existing rough edge louder and higher-stakes. Clear these
before building on top:

- [ ] **Decide tenancy.** One company's fleet → the current single-tenant-per-
      instance model is a *feature*; keep it. Selling to many orgs → you need an
      `org`/`enterprise` scope threaded through config + every storage table. This
      single choice changes Phases 2 and 6. Record the answer at the top of this
      file.
- [ ] **Close the `android/` P0 list** (readme L497-501): per-install keystore
      password, replace EOL spongycastle with maintained BouncyCastle, add a
      release `signingConfig` from CI secrets, raise `targetSdk`. None of it is
      verifiable without an Android build; do it together with the secret-rotation
      item (readme L370-374). The current `MainActivity.java` self-signs with a
      compiled-in password and must not become the DPC as-is.
- [ ] **Confirm the OCSP-availability coupling.** The responder runs in the CA
      process (readme L137-140); a fleet making EAP-TLS validations turns responder
      uptime into Wi-Fi uptime. Decide now whether a read-only responder split is
      required or whether the single-host model is acceptable for this deployment.
- [ ] **Remote-CA `todo!()`s** (readme L246-249) are fine for a self-hosted
      single instance, fatal for a hosted fleet. Mark them in-scope or
      explicitly out (see §10).
- [ ] **Supply chain**: `formats/` is pinned by lock file only; before any fleet
      build, `cargo vendor` + `cargo vet` or tag the personal git deps (readme
      L404-407). A fleet ships an APK and a server; both need reproducible builds.

## 6. Phase 1 — SCEP server (highest leverage; the recommended first commit)

Android's platform certificate installer drives **SCEP** natively from a DPC for
Wi-Fi/VPN. Implementing SCEP server-side means **no custom cert client on the
phone**, and it instantly makes rust-iot usable as the CA backend for MDMs that
already speak SCEP. SCEP is CMS/PKCS#7 wrapped PKCS#10 — the vendored `cms` +
`pkcs7` already cover the format work.

**Scope**
- [ ] A SCEP handler module, e.g. `src/ca/scep.rs`, registered per-CA in
      `ca_register` beside the other endpoints, and a matching CGI action beside
      `register_android` in `src/cgi.rs`.
- [ ] `GetCACaps` (plain-text capability doc, cached/immutable) and
      `GetCACert` (+ message, returns the CA chain as a PKCS#7).
- [ ] `PostPKCSRequest`: parse `PKCSReq` as CMS `SignedData` over an inner
      `CertReqMessages`/`DegeneratePkcs10`, verify the signature, check the
      enrollment credential (see below), hand the inner CSR to the existing
      `ca_submit_request`/`Ca::issue_certificate` path, return the cert (and
      CA/RA certs) as a PKCS#7 `SignedAndEnvelopedData` reply.
- [ ] Polling (`GetCertInitial`) keyed by transaction id, mirroring the
      "poll by serial" pattern `ca_register_android` already uses.
- [ ] **Enrollment authorization** — the one real security decision. SCEP's
      first request is unauthenticated by design, so the security must come from
      a credential: (a) a shared **challenge password** (weak, but the standard
      escape hatch), (b) **per-device one-time enrollment tokens** minted by an
      admin (recommended; ties a request to a device record — see Phase 2), or
      (c) **Android Key Attestation** (recommended; see Phase 4). Pick (b) now,
      design for (c).
- [ ] Reuse `csr_policy_check` so a SCEP-issued cert obeys the same usage rules
      as a browser-issued one.
- [ ] Audit through `Ca::audit_record` with the transaction id as the serial.
- [ ] **Transport notes:** SCEP POSTs from a DPC carry no `Sec-Fetch-Site`, so
      they fall under the existing "non-browser client" path — verify the
      cross-site guard (§3) does not reject them and add a focused carve-out keyed
      on the SCEP content-type if a browser could ever reach it. Keep `MAX_REQUEST_BODY`
      in mind for large RSA envelopes (8 MiB is already ample).

**Done when:** a stock Android emulator's certificate installer enrols a Wi-Fi
EAP-TLS client cert against a local rust-iot over SCEP end-to-end, the request
appears in `ca_list_https_requests`, an admin approval yields an installed
client cert, and a revocation propagates to OCSP. Cover it with a test under
`tests/` (alongside `ca.rs`/`cgi.rs`) plus a CMS round-trip unit test.

## 7. Phase 2 — device identity & lifecycle store

A fleet needs to know *which device* a certificate belongs to, who owns it, what
policy applies, and its state. Today a request is just a row in the certificate
table; that's not enough and the roadmap already wants a missing identity table
(readme L667).

**Scope**
- [ ] New storage in `CaCertificateStorage`: a `device` table
      (device id, serial/IMEI, Android ID, owner, model, OS level, attestation
      result, enrollment time, status, policy reference) and a
      `device_certificate` join. Bump `schema_version` and add a `migrate()` step
      (the migration machinery exists; readme L457-464).
- [ ] Enrollment issues a **device-scoped token** (Phase 1 credential) bound to a
      new `device` row; renewal re-authenticates with the existing device cert.
- [ ] **Unenroll/retire**: revoke the device cert, mark the row, emit OCSP/CRL
      (both exist). This is the cert-side half of "wipe"; the device-side wipe is
      Google's, in Phase 3.
- [ ] A fleet inventory page (reuse the paging + search patterns from
      `ca_view_all_certs` / `ca_refresh_certificate_search`).
- [ ] Extend the audit actor to carry a **device/service principal**, not just a
      cert subject (current `user_certs` is cert-based).

**Done when:** an enrolled device is findable by serial, its certs and status are
listed, retiring it revokes its certs and records an audit line, and the storage
contract test covers the new tables on **both** sqlite and mysql backends (the
pattern already exists in the contract test).

## 8. Phase 3 — thin DPC + Google Android Management API

Only after 1-2, and only if the management half is wanted. Use the **Android
Management API** so policies are **server-defined JSON enforced by Google's
system component**; the DPC stays minimal and rust-iot keeps the logic.

**Scope**
- [ ] Rebuild `android/` as the DPC (after Phase 0 cleans it): a `DeviceAdminReceiver`
      for **profile owner** (BYOD/COPE, `PROVISION_MANAGED_PROFILE`) and **device
      owner** (COBO/COSU); call `DevicePolicyManager` only where Google's managed
      API doesn't cover it.
- [ ] Server side: a Google API client (the `reqwest` + rustls stack is there)
      implementing enterprise + policy CRUD via `androidmanagement/v1` with a
      service-account credential.
- [ ] **Enrollment**: QR `afw#<enterprise>` / NFC / intent, reusing the
      `registerscheme:` deep-link + TOFU pattern from `nfc-desfire`. For
      corporate-owned devices, **pin the CA/fingerprint out-of-band instead of
      TOFU** (readme L552-560 explicitly flags TOFU as the BYOD-appropriate
      choice, not the corporate one).
- [ ] **Cert install from the DPC**: prefer the native SCEP path from Phase 1
      (`setCertAwareWifiConfigurationEnabled`, the cert installer's SCEP), plus
      `installCaCertBundle` (API 33+) / `installKeystoreCertificateChain` when a
      CA bundle or a non-SCEP flow is needed.
- [ ] **Wipe / lock / set-policy**: call Google, then mirror state into the device
      table (Phase 2) and the audit log.
- [ ] Telemetry: subscribe to the enterprise's Pub/Sub notifications and update
      inventory.

**Done when:** a test device enrolls by QR into a rust-iot-managed enterprise, a
policy created in the server is enforced on the device, a Wi-Fi EAP-TLS profile
using a rust-iot cert connects, and a remote wipe from the server actually wipes.

## 9. Phase 4+ — hardening & standards

- [ ] **Android Key Attestation as the enrollment trust gate.** Android returns a
      Google-signed certificate chain proving the key is in TEE/StrongBox and the
      device's boot state (`VerifiedBoot`), with serial/brand/model in the
      attestation extension. Verify it against the Google attestation root in
      `csr_policy_check`/`public_key_readable` and store the result on the device
      row. This is the correct way to decide "an unknown phone's CSR is a real
      corporate device" — far stronger than a shared challenge password, and it
      closes the TOFU concern (readme L552-560) at the protocol level.
- [ ] **CMP server** (RFC 4210 / 9480) if standards-based / zero-touch tooling or
      non-Android platforms are needed. `formats/cmpv2` is ASN.1 shapes only
      (~1.2k lines, no server logic): wire the crate into the main workspace and
      write the `PKIBody` state machine, proof-of-possession and transaction
      handling. Optional for Android; do not block Phase 1 on it.
- [ ] **Fleet-scale transport hardening**: per-device mTLS, rate limiting
      (the construct CGI's per-address lockout at readme L32 is a good model),
      and a standalone read-only responder if Phase 0 flagged availability.
- [ ] **Role-scoped operators**: admin today is one cert + one
      `admin_access_password`. A fleet wants helpdesk-vs-security roles. Extend the
      certifier/permission model before exposing the inventory endpoints broadly.
- [ ] **Multi-org / hosting** (only if §5 chose multi-tenancy): org scoping in
      config + schema, per-org CAs, per-org quota. This is the biggest single item
      and should be its own plan.

## 10. Explicit non-goals

- Not reimplementing Android Enterprise policy enforcement that Google already
  does (`DevicePolicyManager` semantics via the managed API instead).
- Not building an iOS/Windows/macOS MDM here (separate protocols, separate plan).
- Not bypassing zero-touch (Google-controlled).
- Not shipping device private keys server-side ever (the keygen-in-client rule is
  non-negotiable).
- Not turning the CA into a hosted multi-tenant service unless §5 says so; a
  single-tenant authority is the safer default.

## 11. Suggested order of attack

1. Phase 1 SCEP spike against an emulator — proves the whole thesis with one
   handler and reuses `cms` + `Ca::issue_certificate` untouched.
2. Phase 2 device identity store + lifecycle.
3. Phase 4 **Android Key Attestation** gate (do it early; it's the security
   foundation for everything above it, and cheap to bolt onto `csr_policy_check`).
4. Phase 3 thin DPC + Android Management API — only when a real fleet needs
   policy/wipe, not before.
5. Phase 0 tenancy + Phase 4 multi-org only if you decide to host for others.

The first three items keep rust-iot fully self-hosted and already give the part
of "manage corporate Android" that enterprises most want: their own CA issuing
and revoking provably-genuine device certificates.

## 12. Open questions to answer before coding

1. Tenancy: single corporate fleet, or a hosted multi-org service? (changes 2 & 6)
2. Do we need policy enforcement + wipe (Phase 3), or only certificates + identity
   (Phases 1, 2, 4)? The latter is self-hostable; the former is Google-coupled.
3. Which devices at the door: zero-touch reseller hardware (strong boot chain, easy
   attestation) or a mix of BYOD (TOFU/QR, weaker)?
4. Target OS floor? `installCaCertBundle` needs API 33; attestation is broadly
   available but StrongBox-backed keys are device-dependent.
5. Is the existing `register_android` custom flow to be extended, or superseded by
   SCEP with `register_android` kept only for the legacy IoT node?

## 13. Glossary

- **SCEP** (Simple Certificate Enrollment Protocol): legacy-but-ubiquitous HTTP
  enrollment (Cisco/VeriSign, never a formal RFC). Device generates its key
  locally, sends a PKCS#10 wrapped in CMS/PKCS#7 signed+enveloped data, and
  authenticates with a shared *challenge password*; then polls until the CA
  returns the issued cert. Android's and iOS's built-in certificate installers
  speak it natively, which is why it needs no custom client (Phase 1).
- **CMP** (Certificate Management Protocol, RFC 4210 / profile 9480): a stronger,
  properly standardized enrollment protocol with proof-of-possession and
  key-update messages. Not spoken natively by Android, so it needs a client.
  `formats/cmpv2` carries its ASN.1 shapes only (Phase 4).
- **EST** (RFC 7030): simpler TLS-based enrollment; an alternative to CMP.
- **ACME** (RFC 8555): the Let's Encrypt protocol. Designed for domain-validated
  web certs, awkward for device client certs; not used here.
- **DPC** (Device Policy Controller): the Android app a fleet enrolls into, which
  holds device/profile-owner rights and is the bridge to Google's management APIs
  (Phase 3).
- **Android Management API** (`androidmanagement/v1`): Google's server-driven
  model — you define policy JSON on your server and Google enforces it on the
  device, so the DPC stays thin.
- **Android Zero-touch**: factory enrollment for hardware bought through a
  participating reseller and registered with Google. Cannot be bypassed; QR/NFC
  `afw#…` enrollment is the fallback.
- **Android Key Attestation**: Google signs a certificate chain proving a key
  lives in TEE/StrongBox and the device's boot state is verified, with serial and
  model in the extension — the strong way to authorize enrollment (§9).
- **TEE / StrongBox**: hardware-backed key storage on the device; StrongBox is a
  discrete secure element (not present on all devices).
- **EAP-TLS**: certificate-based Wi-Fi/VPN authentication — the main thing a
  fleet needs rust-iot-issued client certs for.
- **COBO / COSU / COPE / BYOD**: device models — Corporate-Owned-Business-Only,
  Corporate-Owned-Single-Use (kiosk), Corporate-Owned-Personally-Enabled, and
  Bring-Your-Own — which decide device-owner vs profile-owner enrollment.
- **TOFU** (Trust On First Use): trusting a peer the first time you see it because
  a human confirmed a fingerprint. Fine for BYOD, too weak for corporate-owned
  (§8); Android Key Attestation replaces it.
- **OCSP / CRL**: online status responder / revocation list, already implemented
  here, used by a device to learn a cert was revoked.
- **PKCS#7 / CMS**: the signed-and-enveloped container format SCEP and CMP wrap
  requests and responses in (vendored as `formats/cms` and `formats/pkcs7`).
