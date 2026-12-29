# Enterprise / corporate Android: proposed upgrade plan

**Status: proposal only. No work in this document has been started.**

> **Rev 3 — scope decided, prototype removed.** Two changes since the first
> draft: (1) **this repository will ship the DPC** (§8), which settles the old
> "fork in the road"; (2) the `android/` prototype has been **deleted** and is not
> to be used, so the DPC is **greenfield**, not a rewrite. Both are load-bearing:
> shipping the client removes the only good reason to speak SCEP (§6.2), and a
> greenfield client means none of the prototype's debt carries forward.

This is the plan of attack for growing `rust-iot` from a self-hosted PKI /
credential-provisioning authority into something that can manage a corporate
Android fleet. It is deliberately a *plan*, not an implementation: every phase
names the files it would touch, the decisions it forces, and the gate that says
it is finished. The security model stays in `readme.md`; the open punch list
stays in the roadmap at the bottom of `readme.md`; day-to-day operations stay in
`runbook.md`. This file only adds the Android-fleet direction and cross-links to
those.

## 1. Scope is set: the repo ships the DPC

"Manage enterprise Android devices" is two different products wearing the same
name. Both are now in scope, but they still do not get built at once.

1. **The identity / enrollment half** — issue per-device and per-user
   certificates (Wi-Fi EAP-TLS, VPN, zero-trust client auth), prove a device is
   a real corporate device, bind it to an owner, revoke it. rust-iot is already
   80% of this, and it is the part enterprises actually *want* self-hosted (they
   dislike cloud-only CAs in a commercial MDM). High value, modest surface, and
   almost every line lands on top of existing subsystems.
2. **The management / policy half** — enforce password rules, app allow/deny,
   work-profile separation, kiosk, remote wipe, compliance, inventory.

**Correction to the earlier draft.** It claimed this half's enforcement point
lives inside Google's platform and cannot be self-hosted. That was wrong: policy
enforcement is `DevicePolicyManager`, which is AOSP, running on the handset, driven
by any app that holds device- or profile-owner rights. What is genuinely
Google-only is the *control plane conveniences* around it — Play app deployment,
zero-touch at purchase, Google-sourced fleet telemetry — not enforcement.

**Decided: this repo ships the DPC**, so both halves are in scope, and the identity
half still leads because a DPC with nothing to enroll against is a shell.

**The decision that replaces the old one: where does control live?**

| | **A. Direct DPC (self-hosted control plane)** | **B. Google control plane** |
|---|---|---|
| Who holds the policy | rust-iot issues it; the DPC applies it via `DevicePolicyManager` | rust-iot posts JSON to `androidmanagement/v1`; Google enforces |
| Works with Google unreachable | yes — enroll, policy, revocation, wipe | no |
| Client effort | larger: you own the policy surface | near-stub DPC |
| Play install / managed configurations | manual, and `installPackage` is restricted for non-privileged apps | first-class |
| Zero-touch | still needs partner registration, then merely launches your DPC | straightforward |
| Fleet telemetry | collected by the DPC | pushed by Google (Pub/Sub) |
| Per-tenant GCP project | not required | required |

**Recommendation: A first, B additive.** rust-iot's whole value is being a
self-hosted authority; a control plane that goes dark when Google is unreachable,
and that needs a GCP project per tenant, undercuts that. Write the policy model so
the *applier* is swappable — same policy document, different transport — and B can
arrive later without re-architecting (§8.1).

```mermaid
graph TD
    A[rust-iot today: CA + PKI + credential issuance] --> P[Phase 0: Android build + signing pipeline, test devices]
    P --> V[greenfield DPC shell, attestation enrollment, device row, cert issued]
    V --> S[device identity + lifecycle store]
    S --> D[DPC policy engine via DevicePolicyManager]
    D --> W[wipe / unenroll / inventory / drift reporting]
    W --> G[optional: Google interop - Management API, Play, zero-touch]
    W --> C[optional: SCEP/CMP for third-party clients]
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
- **The DPC is the most privileged app on the handset.** Minimum permissions;
  `allowBackup=false` plus data-extraction rules; no telemetry beyond the
  authority; and a release signing key guarded like a CA passphrase. The APK is a
  security artifact, not a build output.
- **Management must degrade safely, and revocation must never need Google.** A
  device that cannot reach rust-iot keeps its last policy; a device that should
  lose access loses it through the CA (revoke + OCSP/CRL), which works whatever
  the DPC or Google is doing.
- **Ship a thin vertical slice, not layers.** The first milestone is one phone
  enrolling and reaching Wi-Fi end to end — not four tables, then a DPC, then
  integration discovered at the end.

## 3. Current-state inventory (what already transfers)

Verified against the tree, so the phases below can cite real seams:

| Capability | Where | Fleet need it serves |
|---|---|---|
| x.509 + SSH CAs, issue/reject/revoke, paging, search | `src/ca/mod.rs` (`ca_sign_request`, `ca_revoke_certificate`, …) | Per-device / per-user cert issuance + lifecycle |
| Client-certificate auth (rustls, configurable client certifiers, proxy-header opt-in) | `src/webserver/tls.rs`, `src/webserver/mod.rs` | mTLS to the fleet API; renewals re-present the existing device cert |
| **Non-browser clients are already first-class** | `readme.md` "State changing requests"; `utility::is_mutating_url`/`cross_site_state_change` | A DPC agent sends no `Sec-Fetch-Site`, so it authenticates by client certificate with no special-casing |
| Existing Android enrollment flow: POST CSR, poll by serial | `src/ca/mod.rs:298` `ca_register_android`; `src/cgi.rs:266` `register_android` | Precedent + reusable plumbing for a fleet agent |
| CSR public-key/signature policy check | `csr_policy_check`, `public_key_readable`, `signature_readable` | Where an Android **Key Attestation** check attaches |
| WASM client-side keygen + PKCS#12 assembly | `js/`, roadmap L233-234 | Keys never leave the device; user p12 export |
| AndroidKeyStore-wrapped non-exportable device key + CSR→validate→install + TOFU | `nfc-desfire/src/android_nfc/{keystore,certificate}.rs` | The hardest mobile-identity primitive, already works |
| Deep-link enrollment (`registerscheme:`) | `nfc-desfire/` | Seed for QR `afw#…` / NFC provisioning intents |
| OCSP responder, audit table, `/health`, `schema_version` + `migrate()` | `src/ca/mod.rs`, `ca_common.rs` `CaCertificateStorage` | Cert status for devices, compliance records, schema growth |
| Vendored `cms`, `crmf`, `pkcs7`, `pkcs12`, `x509-ocsp`, `cmpv2` | `formats/` | **SCEP = CMS/PKCS#7; CMP = RFC 4210.** The crypto data-structures are already in-tree (currently unused by the main crate — `grep 'cms::' src/` is empty) |
| 8 MiB body ceiling | `src/webserver/mod.rs:373` `MAX_REQUEST_BODY` | Already large enough for PKCS#7 SCEP envelopes — no change needed |

**Bottom line:** the server-side substrate for a corporate Android fleet is
present. What is missing is (a) an enrollment path that binds a request to a
genuine device — attestation-based enrollment (§6.2), now clearly the right choice
because the client is ours — (b) a device-identity + lifecycle store, and (c) the
DPC itself, which has to be written from scratch.

### 3.1 There is no Android client to build on

The `android/` prototype has been deleted and is explicitly not to be reused, so
**Phase 3 is greenfield**. Two consequences worth stating up front.

**What survives as a reference is `nfc-desfire/`**, a Rust + egui Android app that
already solved the hard parts of the identity path: a non-exportable key sealed by
an `AndroidKeyStore` AES-GCM key (`src/android_nfc/keystore.rs`), validating a
returned certificate before trusting it (`certificate.rs`), per-host authority
trust that fails closed, `allowBackup=false` with `fullBackupContent` and
`dataExtractionRules`, and network work off the UI thread. Those decisions transfer
to the DPC even though that codebase is not a DPC and is built with `xbuild` rather
than gradle.

**What the deletion does *not* undo.** The prototype is still in git history, and
it carried compiled-in credentials (the keystore passwords at the old
`MainActivity.java:93,177,209`) plus a pinned gradle wrapper. Removing the files
changes nothing about exposure: the rotation and history-scrub item at
`readme.md` L370-374 stands, and is now the only remaining action on it. Do not let
the deletion be read as remediation.

**Also now stale, and needing a separate decision:** `.github/dependabot.yml`
still declares a `gradle` ecosystem for directory `/android`, and `readme.md`
L492-501 plus L356-374 describe the removed app. The roadmap entries are a
historical audit record, so the honest fix is to mark them historical rather than
delete them — outside this plan's scope, flagged in §12.

## 4. External dependencies, split by what forces them

**Unavoidable, even for a fully self-hosted DPC**

- **Google's Android Keystore attestation roots.** Hardware attestation chains to
  a Google key, so the primary enrollment gate (§6.2) means pinning those roots and
  monitoring rotation. Note this is a *root of trust*, not an API call: nothing
  talks to Google during enrollment, and it works on an airgapped network.
- **A release signing key and a distribution channel** for the DPC — Play internal
  track, or a verified sideload path. A DPC's package name is permanent once device
  owner is granted, so choose it deliberately.
- **Real hardware** for device-owner provisioning, hardware attestation, StrongBox,
  kiosk and wipe (§5). An emulator cannot stand in for all of it.

**Only if the Google control plane is chosen (§1 option B, §8.1)**

- A **Google Cloud project + service account per tenant**, with an **Android
  Enterprise** registered, for `androidmanagement/v1`.
- **Pub/Sub** for device-state notifications, and **FCM** for wake-ups. A direct
  DPC can poll instead — self-hosted, at the cost of battery and latency. That is a
  genuine trade to be taken deliberately, not a formality.
- **Android Zero-touch**: partner registration plus reseller-sourced hardware.
  Zero-touch only launches a DPC with extras, so it works with option A too — but
  the registration and supply chain are still Google's.

## 5. Phase 0 — pre-flight gates (do not skip)

A fleet makes every existing rough edge louder and higher-stakes. Clear these
before building on top:

- [ ] **Decide tenancy.** One company's fleet → the current single-tenant-per-
      instance model is a *feature*; keep it. Selling to many orgs → you need an
      `org`/`enterprise` scope threaded through config + every storage table. This
      single choice changes §7 and the multi-org item in §9. Record the answer at
      the top of this file.
- [ ] **Choose the control plane (§1 A vs B).** This is now the first decision, not
      a Phase 3 afterthought: it determines whether a GCP project and a per-tenant
      enterprise are prerequisites, and what the DPC's policy applier looks like.
- [ ] **Create the DPC as a new project.** Nothing in `android/` may be carried
      over. Pick the package name as if it were permanent — a device owner cannot
      be moved to a different package later without wiping the device — and pick
      current tooling from day one (supported AGP, JDK, `compileSdk`/`targetSdk`, a
      maintained crypto library if any is needed at all; the prototype's EOL
      spongycastle dependency is a lesson, not an asset).
- [ ] **Decide the minSdk deliberately.** Hardware key attestation needs API 24,
      `installCaCertBundle` needs API 33, and the DPC's floor is a fleet-policy
      decision about which handsets the company will support.
- [ ] **Stand up the Android build pipeline before writing features**: a
      `signingConfig` fed from CI secrets, an artifact store for the APK, provenance
      for what was signed, and a CI job that builds the DPC the way the Rust side is
      built. The deleted prototype had no `signingConfig`, which is how its
      credentials ended up in the source.
- [ ] **Get real test devices**, ideally two models: one with a discrete StrongBox,
      one without. Device-owner provisioning via `adb` works on an emulator and
      proves the *rejection* path (emulator attestation is software-only), but
      hardware attestation, kiosk, and wipe all need physical handsets.
- [ ] **Bake the manifest prerequisites in from the first commit**: `allowBackup=
      "false"` with `fullBackupContent` and `dataExtractionRules`, a
      `BIND_DEVICE_ADMIN` receiver with `device_admin.xml` listing only the policies
      actually used, and the smallest permission set that works. Declaring unused
      `<uses-policies>` is both an attack surface and a procurement question.
- [ ] **Rotate the deleted prototype's credentials and scrub history**
      (`readme.md` L370-374). Deleting `android/` removed the files but not the
      compiled-in keystore passwords from git history.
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

## 6. Phase 1 — device-certificate enrollment (attestation-first; SCEP optional)

> **Revised after the SCEP weaknesses review.** SCEP is still a legitimate
> *interop* target, but it is no longer the recommended first commit. §6.1 is the
> acceptance gate for the SCEP endpoint if it is built; **§6.2 is now the primary
> enrollment path.**
>
> **With this repo shipping its own DPC (§8), the case for SCEP weakens further.**
> Its one real advantage was letting Android's *platform installer* do the cert
> dance on a client you do not control. We control the client, so SCEP is deferred
> to optional third-party interop rather than being a first deliverable.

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

### 6.1 SCEP threat model and required mitigations (acceptance gate)

Every weakness below follows from SCEP's design goal — let a device with *no
prior identity* get a cert — plus the fact that it predates modern crypto and
was never made a standard (expired Gutmann drafts, so dialect drift is baked in).
**If this endpoint is built, none of these mitigations are optional.**

| Weakness | Required mitigation | Seam |
|---|---|---|
| Shared **challenge password**: one leak lets anyone enroll; rotating it re-provisions the fleet | per-enrollment **one-time tokens** bound to a device row, consumed on use; keep PENDING-then-approve | Phase 2 table; `ca_list_https_requests` |
| Legacy crypto: spec mandates single-DES content encryption and `pbeWithMD5AndDES-CBC`, MD5-derived transaction id | advertise a minimal `GetCACaps` (`AES`, `SHA256`, `POSTPKIOperation`, `GETINITIAL`) and **refuse** the rest | `csr_policy_check` |
| Requester self-asserts subject/SAN/EKU, so it can request another device's identity | ignore the CSR subject; derive identity from the token/attestation; enforce usages | existing policy checks |
| Outer self-cert, inner PKCS#10 and the claimed key can all differ | assert the three SPKIs are equal, explicitly | `nfc-desfire` `certificate.rs` precedent |
| **No server authentication in the protocol** — borrowed entirely from TLS, so TOFU on first use lets a MITM capture the challenge | TLS-only (refuse cleartext as `rust-iot-cgi-construct` does); pin the CA/fingerprint out-of-band for corporate-owned | readme L25 pattern; §8 |
| Replay of a captured `PKCSReq` can mint a second certificate | store `(transactionID, senderNonce, CSR hash)` and reject duplicates | new |
| Unauthenticated POST → enrollment spam and approval-queue exhaustion | validate the token *before* any crypto; per-address rate limit + lockout | readme L32 pattern |
| **Renewal proves nothing**: the old cert is only referenced by issuer + serial | authenticate renewals by *holding the key* (mTLS with the device cert), never by name reference | rustls client-cert verifier |
| No lifecycle enforcement; in practice fleet certs live for years | short `days`, forced renewal, revoke on unenroll | CA config; OCSP |
| Enrollment endpoint sits beside the signing key | RA/CA separation: sign in the HSM, keep the RA at the edge | blocked on `LocalOrRemoteCa::Remote` (`todo!()`) |
| Subjects and serials are PII | log serials and counts, never certificate payloads | readme L635 precedent |

**Three things SCEP cannot fix, however it is configured:** a shared secret's
blast radius is fleet-scale; the protocol cannot prove the requester is a genuine
device; and with no standard there is nothing to converge dialects onto. Those
three are the argument for §6.2.

### 6.2 Alternatives — and whether SCEP is needed at all

**Not strictly.** SCEP earns its place only by being spoken natively by Android's
certificate installer (and by third-party MDMs and network gear). Once rust-iot
supplies the client as well — which it does the moment a DPC exists — the platform
installer is not needed, and a stronger path is available.

| Option | Native on Android | Authorization model | Verdict |
|---|---|---|---|
| **Attestation-based enrollment** | yes (AndroidKeyStore) | Google-signed hardware attestation | **strongest; build this** |
| **SCEP** | yes (platform installer) | challenge password | interop / installer-driven flows only |
| **CMP** (RFC 4210, profiles 9480/9810) | no — needs a client | proof of possession; can carry attestation | standards-correct; later, if procurement or non-Android platforms demand it |
| **EST** (RFC 7030) | no | TLS-authenticated | aimed at network gear, not phones |
| **ACME** (RFC 8555) | no | domain-validation challenges | wrong tool for device client certs |
| `installKeystoreCertificateChain` | yes | private key handed to the DPC | **rejected** — breaks "keys never leave the device" |
| FIDO2 / WebAuthn platform authenticator | yes, app-level | attested, phishing-resistant | no supported route to Wi-Fi EAP-TLS on Android today |

**The primary path: attestation-based enrollment.** It needs no enrollment
protocol at all, only the submit-then-poll flow `ca_register_android`
(`src/ca/mod.rs:298`) already implements:

1. The DPC generates a **non-exportable** key pair in AndroidKeyStore with
   `KeyGenParameterSpec.Builder.setAttestationChallenge(nonce)`, the nonce minted
   fresh and single-use by rust-iot (this is the replay defence).
2. `KeyStore.getCertificateChain(alias)` returns the leaf plus a Google attestation
   chain carrying `attestationChallenge`, key origin, OS and patch levels, and
   `rootOfTrust` (verified boot key, device-locked flag, boot state).
3. rust-iot **verifies that chain against a pinned Google Android Keystore
   attestation root**, rejects any chain that does not reach it (a self-signed
   leaf means *software* attestation, worthless for a fleet), requires
   `verifiedBootState = Verified` and an unlocked-elsewhere device, checks the
   echoed nonce and that the leaf SPKI is the key actually being certified, then
   issues through `Ca::issue_certificate` and records the result on the device row
   (Phase 2).
4. The DPC installs the CA bundle (`installCaCertBundle`, API 33+) and points an
   EAP-TLS profile at the keystore alias. No PKCS#10, no PKCS#7, no challenge
   password.

Design around three caveats: **device-ID attestation** (`attestationIdSerial`,
`attestationIdImei`) works only where the OEM provisioned those keys, so serial and
model should come from the Android Management API device resource rather than the
attestation; pinning and monitoring rotation of Google's attestation roots is a
Google dependency in its own right (§4); and proof of possession should still be
demonstrated — sign a challenge, or require the device's own TLS handshake —
rather than assumed from the chain.

**So: demote SCEP.** Attestation-based enrollment is the primary flow; it extends
a seam that already exists, removes every §6.1 weakness that stems from a shared
secret, and adds a guarantee the platform cannot otherwise give. Since the repo now
ships its own DPC, the bar for building SCEP is simply *"some client we do not
control must enroll"* — a third-party MDM, or network gear outside the DPC — and
then §6.1 is its acceptance gate. Worth noting the direction of travel: Apple has
moved device identity toward ACME-based automatic issuance, while Android still routes
it through the SCEP-era installer, which makes SCEP a compatibility affordance rather
than the future.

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
      (both exist). This is the cert-side half of "wipe"; the device-side half is
      the DPC's own `wipeData()` in Phase 3, which is why retire-and-wipe must be
      one audited operation rather than two that can disagree.
- [ ] A fleet inventory page (reuse the paging + search patterns from
      `ca_view_all_certs` / `ca_refresh_certificate_search`).
- [ ] Extend the audit actor to carry a **device/service principal**, not just a
      cert subject (current `user_certs` is cert-based).

**Done when:** an enrolled device is findable by serial, its certs and status are
listed, retiring it revokes its certs and records an audit line, and the storage
contract test covers the new tables on **both** sqlite and mysql backends (the
pattern already exists in the contract test).

## 8. Phase 3 — the DPC, built in this repo

A first-class deliverable of the repository, written from scratch (§3.1). The
assumed design is **option A from §1**: rust-iot is the control plane,
`DevicePolicyManager` is the enforcement engine, and Google is optional (§8.1).
Language choice is an open question (§12) — the precedent in `nfc-desfire/` is Rust
over JNI with `xbuild`, while a conventional Kotlin/gradle build has far more
Android-API headroom and a bigger hiring surface.

**Provisioning**

- [ ] `DeviceAdminReceiver` subclass plus `res/xml/device_admin.xml` declaring only
      the policies actually used.
- [ ] **Device owner** (COBO/COSU) via `PROVISION_MANAGED_DEVICE` for
      corporate-owned hardware, and **profile owner** (COPE/BYOD) via
      `PROVISION_MANAGED_PROFILE`. Decide which v1 supports: they are different
      products in practice, and getting out of the wrong one means a factory reset.
- [ ] Server endpoint and single-use enrollment token delivered as provisioning
      intent extras, reusing the deep-link pattern proven in `nfc-desfire`
      (`registerscheme:`) rather than inventing a second bootstrap. For
      corporate-owned handsets, **pin the CA or its fingerprint out of band instead
      of TOFU** (readme L552-560 flags TOFU as the BYOD-appropriate choice).
- [ ] Refuse to provision when attestation does not verify (§6.2), and make the
      refusal legible to whoever is holding the phone: expected versus received,
      with a way to report it.

**Policy engine**

- [ ] One **policy document** — versioned, signed, hash-addressed — handed out by
      the server and applied through `DevicePolicyManager`: password rules, camera
      and screen-capture, app install controls, status bar and kiosk lock,
      `setQuietModeEnabled` for a work profile, restrictions and managed
      configurations. Store it beside the other authority configuration; the DPC
      keeps only the last-applied version.
- [ ] **Idempotent apply that reports a per-setting result,** so the authority can
      show drift instead of assuming compliance. Designing the drift report in now
      is cheap; retrofitting it after a fleet exists is not, and it *is* the
      compliance report.
- [ ] **Safe degradation.** Unreachable authority keeps enforcing the last policy
      and never clears itself. Loss of access is achieved by revoking the device
      certificate (§7), which works offline and does not depend on the DPC being
      cooperative.

**Identity, configuration and transport**

- [ ] Non-exportable attested key in `AndroidKeyStore`; enroll and renew through
      §6.2; install the CA chain with `installCaCertBundle` (API 33+).
- [ ] Wi-Fi EAP-TLS and VPN profiles pointing at the keystore alias. **Never
      `installKeystoreCertificateChain`** — it requires the private key in hand,
      which breaks the rule in §2.
- [ ] The DPC authenticates to rust-iot with its own client certificate, which the
      existing non-browser-client path already accepts (§3). **Poll with backoff
      first;** add FCM only if latency justifies it, so a self-hosted deployment is
      never forced to run Firebase.

**Self-protection and lifecycle**

- [ ] No secrets in `SharedPreferences` and none in source; wrap anything
      persisted with an `AndroidKeyStore` key, as `nfc-desfire/keystore.rs` does.
- [ ] Tamper-evident logging of policy applies into the audit trail, and a debug
      surface that cannot leak an enrollment token or a private log.
- [ ] **An update path that survives admin rights.** Decide Play-managed versus
      authority-hosted APK, how a forced update happens, and how a broken DPC is
      replaced on a device owner — the answer is usually "it cannot be, without a
      wipe," which is a strong argument for shipping a narrow v1.
- [ ] **Wipe / lock / unenroll**: `wipeData()` driven by an authenticated command
      from the authority, mirrored into the device row (§7) and audited. Note this
      is exactly what the first draft of this plan assumed Google would do; with
      option A the DPC does it directly.

**Done when:** a physical handset is provisioned to device owner by this DPC, holds
an attested non-exportable key, receives a rust-iot-issued certificate, connects to
WPA2/WPA3-Enterprise Wi-Fi with it, applies a password and camera policy pushed from
the server and reports drift, keeps enforcing while the server is unreachable, and a
remote wipe from the server actually wipes.

### 8.1 Optional Google interop (later, additive)

Only for what only Google provides. Keep it behind the same policy document so
option A stays the default and nothing in Phases 1-3 has to be re-litigated.

- [ ] An `androidmanagement/v1` client (the `reqwest` + rustls stack is already
      there) with a per-tenant service account, mapping the §8 policy document onto
      Google's policy schema rather than inventing a second model.
- [ ] Play managed app install and managed configurations.
- [ ] Pub/Sub notification ingestion to refresh inventory between check-ins.
- [ ] Zero-touch portal registration and a reseller path for hardware bought
      pre-enrolled.

## 9. Phase 4+ — hardening & standards

- [ ] **Extend the attestation policy.** Attestation verification ships as the
      primary enrollment path in §6.2, so what is left here is the hardening: pin
      and rotate Google's attestation roots, decide how `verifiedBootState`,
      `attestationSecurityLevel` (TEE vs StrongBox) and patch level gate issuance,
      and where device-ID attestation is unavailable bind serial and model from the
      §7 device row plus the administrator's assignment rather than trusting a
      self-reported value.
- [ ] **SCEP server — deferred, interop only.** Kept on the list because a
      third-party MDM or non-DPC client may one day need it; if so, §6.1 is its
      acceptance gate, not a suggestion. Nothing in Phases 1-3 depends on it.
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

- Not reimplementing Android's **enforcement engine**. The DPC *calls*
  `DevicePolicyManager`; it does not try to recreate policy semantics the platform
  already provides, and the server holds a policy document rather than a second
  control plane.
- Not taking a Firebase dependency by default: polling first, FCM only on measured
  need (§8).
- Not building an iOS/Windows/macOS MDM here (separate protocols, separate plan).
- Not bypassing zero-touch. It is Google-controlled and needs partner registration,
  though it works with option A: it only launches a DPC with extras.
- Not shipping device private keys server-side ever (the keygen-in-client rule is
  non-negotiable).
- Not reusing anything from the deleted `android/` prototype (§3.1).
- Not turning the CA into a hosted multi-tenant service unless §5 says so; a
  single-tenant authority is the safer default.

## 11. Suggested order of attack

1. **Decide the control plane** (§1 A vs B) and the DPC language (§12). These shape
   everything downstream more than any other choice.
2. **Phase 0 gates**: new DPC project with a signed, CI-built pipeline; test
   devices; minSdk; manifest prerequisites; tenancy.
3. **First vertical slice — one phone, end to end.** DPC shell → attestation
   enrollment (§6.2) → device row (§7) → certificate issued → EAP-TLS Wi-Fi
   connects. Nothing else. This is the smallest thing that proves the whole plan,
   and it exercises the client and the authority together instead of leaving
   integration to the end.
4. **Policy v1**: a versioned signed policy document, idempotent apply, drift
   reporting, and wipe/unenroll wired into the audit trail as one operation.
5. **Lifecycle hardening**: renewals, revocation, operator roles, rate limiting,
   and the §6.1 posture on every endpoint that ships.
6. **Optional, in whatever order demand dictates**: Google interop (§8.1), SCEP for
   third-party clients (§6.1), CMP for standards-driven procurement, multi-org
   hosting if §5 chose it.

Steps 1-4 stay self-hosted end to end — no GCP project, no Firebase — and already
constitute a usable corporate Android capability: provably-genuine devices,
authority-issued certificates, enforceable policy, and a wipe path.

## 12. Open questions to answer before coding

1. **Control plane**: direct DPC (A) or Google's Management API (B)? §1 recommends
   A with B additive, but this is the decision that fixes the DPC's architecture.
2. **DPC language and build**: Kotlin with gradle, or Rust over JNI as
   `nfc-desfire/` does with `xbuild`? The Rust route reuses in-house experience and
   shares crypto code; the Kotlin route has far more Android-API headroom and no
   fork of a build tool to maintain.
3. Tenancy: one company's fleet, or a hosted multi-org service? Multi-org changes
   the schema and makes the remote-CA `todo!()`s mandatory.
4. Which provisioning modes must v1 support — device owner only, or profile owner
   (BYOD) too? They are effectively different apps.
5. minSdk: 24 buys attestation, 33 buys `installCaCertBundle`. Which handsets must
   the company support?
6. Distribution: Play (internal track) or authority-hosted APK? This decides the
   update mechanism, and therefore how a broken DPC is recovered on a device owner.
7. Offline behaviour: how long may a device go without the authority before it is
   marked non-compliant, and does anything revoke on that timer?
8. Which settings are in policy v1? A small, honest set beats a long list that is
   half-implemented.
9. Housekeeping from the deletion (outside this plan, but blocking a clean start):
   `.github/dependabot.yml` still targets the `/android` directory, and `readme.md`
   L356-374 and L492-501 describe the removed app. The roadmap entries are an audit
   record, so they want marking as historical rather than deleting.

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
- **DPC** (Device Policy Controller): the Android app a handset is provisioned
  onto, which holds device- or profile-owner rights. **This repo builds it** (§8);
  Google's management APIs are optional around it (§8.1).
- **Device owner / profile owner**: two admin relationships. Device owner governs
  the whole handset (corporate-owned, kiosk); profile owner governs only a work
  profile on a personally-owned device. Neither converts into the other in place.
- **`DevicePolicyManager` (DPM)**: the Android API a device or profile owner calls
  to enforce policy — password rules, camera, install, kiosk, `wipeData()`. The
  enforcement engine the DPC drives, and the reason option A can be self-hosted.
- **EMM / MDM**: Enterprise / Mobile Device Management, the product category.
- **Play Integrity**: Google's device-attestation service. A stronger device claim
  than self-reported fields, but a live Google dependency; Android Keystore
  attestation needs no such call (§4).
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
