# Operations runbook

Day-to-day procedures for an installed authority. The security model (why each
secret lives where it does) is in `readme.md`; production findings and the
remaining punch list are the roadmap at the bottom of `readme.md`.

Everything below assumes the defaults: configuration in `/etc/rust-iot`, the
service unit `rust-iot-{name}`, and status in `journalctl -u rust-iot-{name}`.

**Read this first: a tpm2-sealed configuration is not portable to another
host.** The sealed key beside the configuration can only be unsealed by the
physical tpm that sealed it, bound to the master secret file. Copying
`/etc/rust-iot` to a different machine (or restoring a VM snapshot onto new
virtual hardware) produces a configuration that cannot be opened, no matter
what key file you hand it. A backup restores onto *this* host, or onto a host
that runs `rust-iot-construct` again.

## Backup and restore

Back up, at minimum:

- the whole configuration directory (`/etc/rust-iot` by default):
  `{name}-config.toml`, `{name}-password.bin` and `{name}-password.salt` (or
  `{name}-credentials.bin` where there is no tpm), and the p12 documents the
  configuration names;
- `/etc/rust-iot/master.key`, the master secret the sealed key is bound to
  (or the location `RUST_IOT_MASTER_KEY_FILE` names, if different);
- the database.

Keep the backups encrypted at rest with the same care as the live files: the
directory plus the master secret together are everything an attacker needs.

For the database, `rust-iot-destroy` refuses to delete without a verified dump,
and writes one into the configuration directory on every destruction. For
routine backups, take the same dump:

```sh
# sqlite: a consistent snapshot that does not stop the service
sqlite3 /etc/rust-iot/<database>.sqlite "VACUUM INTO '/backup/rust-iot-$(date -u +%Y%m%d%H%M%S).sqlite'"
# mysql: likewise consistent
MYSQL_PWD='<database password>' mysqldump --single-transaction --routines \
    -h <host> -u <user> <database> | gzip > /backup/rust-iot-$(date -u +%Y%m%d%H%M%S).sql.gz
```

Restore:

1. Stop the service: `systemctl stop rust-iot-{name}`.
2. Put the configuration directory and the master key file back, with their
   modes: configuration and secret files `0600`, owner the service account.
3. Restore the database dump (a fresh sqlite file at the configured path, or
   `gunzip < dump.sql | mysql <database>`).
4. `systemctl start rust-iot-{name}` and check the journal comes up clean.

If the tpm itself was replaced or reset, the sealed key is gone even though the
host is "the same": see *Lost tpm* below.

## Upgrading

Migrations run automatically when the service loads its authority: the database
carries a `schema_version` row, and a newer program applies the steps it needs
at start up. A program **older** than the database refuses to open it rather
than corrupting it, which is the only thing to know: do not roll the binary
back past a migration without restoring the database backup first.

```sh
systemctl stop rust-iot-{name}
# install the new binaries (.deb or the release artifacts)
systemctl start rust-iot-{name}
journalctl -u rust-iot-{name} -b | grep -iE "schema|migrat"
```

Any `Restart=` behaviour comes from
`/etc/systemd/system/rust-iot-{name}.service.d/restart.conf`, written when the
service is installed; upgrading the binaries does not touch it.

## Master key rotation

The master secret is the value in `/etc/rust-iot/master.key`; the sealed key
beside each configuration is bound to it. Rotation means re-sealing, and
re-sealing happens when a configuration is built, so:

1. `systemctl stop rust-iot-{name}`.
2. Move the old key aside (`master.key` → `master.key.old`) — the live sealed
   blob will not open until the rebuild finishes, so do not pause between steps.
3. Write the new secret, mode `0600`:
   `head -c 32 /dev/urandom | base64 > /etc/rust-iot/master.key`.
4. Run `rust-iot-construct` again on this host to rebuild the configuration
   against the new secret (the wizard shows the tpm it is sealing against
   before it writes anything). The `--config`/answers flow is documented under
   *Setup* in `readme.md`.
5. Start the service, verify, then destroy `master.key.old` (shred, do not just
   `rm`).
6. Take a fresh backup: the old backup is now a time bomb of a secret nobody
   needs twice.

## Lost tpm

A replaced, reset or dead tpm cannot unseal `{name}-password.bin`, and there is
no escrow: the sealing exists precisely so that no other copy can be made.
Recovery rebuilds the configuration while leaving the authority's issued
certificates untouched, because those live in the database and the hsm:

1. Re-run `rust-iot-construct` on the machine, same configuration directory,
   same paths, same database. The new tpm seals a new key; the wizard needs the
   same answers (hsm pins, admin access password, database password) the
   original build used — this is why they belong in the password manager.
2. If the original answers are lost, the authority is not: build a *new*
   authority and re-issue the certificates that matter. Revocation still works
   for as long as the old database serves ocsp.
3. Prevent this: keep the construct answers and the master key file in the
   backup, or run without tpm2 sealing where losing the hardware is
   unacceptable (`readme.md` explains what each mode actually protects
   against).

## Changing hsm pins

The pins live inside the sealed configuration; the hsm's own pins are separate.
Change the pin on the token first, then re-enter it into the configuration the
same way construction supplied it (prompted wizard, or the
`rust-iot-cgi-construct` flow — pins never belong in unit files or the
environment on production hosts):

```sh
# user pin, works against any pkcs#11 module including SoftHSM
pkcs11-tool --module /path/to/module.so --login --pin <old-pin> --new-pin <new-pin>
# security officer pin (SoftHSM example)
softhsm2-util --token ecdsa --so-pin <old-so-pin> --new-so-pin <new-so-pin>
```

The scripts used for development hsm setup (`hsm_ecdsa.sh`, `hsm.md`) read
`HSM_PIN` / `HSM_SO_PIN` from the environment for exactly this reason; nothing
pin-related should ever be committed.

## Ports and firewall

Open exactly what the instance answers on, nothing more. The ports are chosen
at construction time and recorded in `{name}-config.toml` under `http.port` and
`https.port` (the test suite uses 3000/3001; production is the operator's
choice):

- **https**: the only port that carries administration, enrollment pages,
  downloads and the ocsp responder.
- **http**: optional redirect/compat listener. If it exists only to redirect,
  it is fine to expose; if the instance answers real traffic on it (some
  reverse-proxied layouts do), treat it as public and keep anything privileged
  behind the https listener.
- the database port (sqlite is a file, mysql is a server): never exposed; it is
  reachable only from this host.
- nothing else listens: ocsp, the pages and the admin endpoints are all served
  by the same https listener.

## Time (NTP)

An authority is a signing clock: certificate validity windows, revocation
dates, and ocsp `thisUpdate`/`nextUpdate` all compare wall time. A drifting
clock issues certificates that look expired to clients and responses that
verifiers discard. Run `chronyd` (or `systemd-timesyncd`) on every host that
signs or answers ocsp, and treat NTP as part of the service dependency, not an
optional nicety.
