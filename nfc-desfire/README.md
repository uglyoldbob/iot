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

Before a build can reach an authority, two files have to be filled in:

- `provisioning/issuer-ca.pem` - the authority's issuing CA, PEM. This is the only TLS trust
  anchor; the public root certificates are removed, so the phone accepts nothing it was not
  built to trust.
- `provisioning/allowed_hosts.txt` - the authority host, one per line. Registration arrives
  over an exported deep link that any page, QR code or app can fire, so a host that is not
  listed here is refused.

Both ship as placeholders. A placeholder fails closed: the app makes no request at all and
says on screen that the installation is unprovisioned. Do not "fix" that by re-adding
hostname verification exceptions; put the CA in and rebuild.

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
