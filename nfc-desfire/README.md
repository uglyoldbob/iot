# egui Android Demo

This is my attempt at getting latest version of the
[`egui`](https://github.com/emilk/egui) demo to work on Android.

Optimized for size the resulting `egui-android-demo.aab` is 2.4M.

Built using [`xbuild`](https://github.com/rust-mobile/xbuild)

Use the fork or xbuild at https://github.com/uglyoldbob/xbuild 
Put the nxp nfc aar in the libs folder

The fork has to carry two things upstream does not, both used by this app's
`manifest.yaml`: `allow_backup`, `full_backup_content` and `data_extraction_rules` on the
`application` element, and a `res_dir` key that copies a `res/` tree into the gradle project
alongside the existing `java_code_dir`. Without them the manifest is `deny_unknown_fields`
and the build stops with an unknown key error.

## Provisioning

The authority runs a private certificate authority, invisible to the system trust store, so the
phone has to know what to trust before it can enrol. **That decision belongs to the holder of
the phone, not to whoever built the APK.** One build works against every authority, and adding
an authority is something you do on the device.

There are three ways to add one, all from the main screen:

- **The authority's link.** The "Open in Android App" link (or QR code) on the authority's page
  names its host. If this device already trusts that host it goes straight through; if not, the
  app asks before it contacts anything.
- **A host typed in.** For an authority reached by name rather than by link.
- **The CA certificate entered by hand.** Under "Trusted authorities", when the operator hands
  over their certificate on a web page, on paper or by mail. Nothing on the network takes part
  in the decision at all, and the approval survives every rotation of the certificates below
  that CA.

When a host is not trusted yet, the app makes one ordinary, fully verified connection to it.
If the certificate chains to a root this phone already trusts, that is that: it is used the way
a browser would use it. If it does not, the app asks the holder about the certificate the host
presented - subject, issuer, validity dates and SHA-256 fingerprint - and stores nothing until
they agree that the fingerprint matches what their authority published.

What is approved is kept in the app's own directory (`authorities.toml`, next to the settings),
per host:

- a pinned authority is the only trust anchor for that host; the public roots are switched off
  for it, so a certificate for `pki.example.com` issued by some random public CA is refused
  even after the real one was trusted;
- the hostname check is never switched off anywhere, which is the check the old
  `danger_accept_invalid_hostnames(true)` threw away, and it stays on for pinned certificates
  too;
- "Remove" on the same screen takes the trust away, and it stays away across restarts.

Trust on first use is only as strong as the fingerprint comparison, and the app does not pretend
otherwise: it is the same contract SSH puts in front of you. That is why an unapproved host is a
question rather than a request, why nothing is stored on the holder's behalf, and why the CA
certificate can be entered by hand instead. Do not "fix" a refusal by reaching for hostname
exceptions; there is one place in the app that ignores a certificate - `provisioning::discover`,
which uses it only to read the peer certificate off the handshake - and widening it is the way
this stops working.

The earlier design baked the issuing CA into the binary with `include_str!`. It could not work:
`*.pem` is gitignored, so the certificate was not in the repository and a fresh clone did not
compile at all, and worse, every authority needed its own build. There is no build-time input
left to fill in; the `provisioning/` directory that held one has been removed.

## Dependencies

`xbuild` requires additional tools that cannot be automatically installed
with `cargo install xbuild`. Consider installing with a system package
manager instead.  For instance, `pacman -Si xbuild` for Arch Linux.

You can use `x doctor` to check which tools are detected by `xbuild`.
Not all are required to build this project, but at least `lld` and
`llvm-readobj` is needed. 

Please check on how to install these tools with your preferred
distribution's documentation.


## Building

    x build --arch arm64 --platform android

## Running

    x run --device <DEVICE>

### Example

    $ x devices
    host                                              Linux               linux x64           Arch Linux 6.6.2-arch1-1
    adb:d535946                                       OnePlus5T           android arm64       Android 10 (API 29)
    $ x run --device adb:d535946 
