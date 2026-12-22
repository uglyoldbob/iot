#!/usr/bin/env bash
#
# Run the tpm2 test suite with the environment the "tpm2" cargo feature needs.
#
# Two different things have to be pointed at the same tpm2-tss installation, which is why
# this is not just a plain `cargo test --features tpm2`:
#
#   * The build finds it through pkg-config. Anything older than 4.1.3 is refused, and
#     most distributions still ship 4.0.x, hence scripts/build-tpm2-tss.sh.
#   * The test binary finds it at run time through the soname libtss2-esys.so.0. Nothing
#     in the binary records where the libraries came from (there is no RUNPATH), so a
#     distribution installed 4.0.x satisfies the soname and is used instead of the 4.1.3
#     the binary was compiled against. That is a silent substitution rather than an
#     obvious failure, which is why LD_LIBRARY_PATH is set here.
#
# Usage:
#   scripts/test-tpm2.sh [options] [-- extra cargo test arguments]
#
# Examples:
#   scripts/test-tpm2.sh
#   scripts/test-tpm2.sh -- --nocapture tpm2_auth_required
#   TPM2_TSS_PATH="$HOME/.local" scripts/test-tpm2.sh
#   RUST_IOT_TPM2_TCTI=swtpm:host=localhost,port=2321 scripts/test-tpm2.sh
#
# Options:
#   -n, --dry-run   report the tss installation, the tpm that will be used and the
#                   resolved environment, then exit without building or running anything
#
# Environment:
#   TPM2_TSS_PATH       the tpm2-tss install prefix to use, default tss-prefix at the top
#                       of the checkout. If
#                       that is not an installation, whatever pkg-config offers is used
#                       instead, provided it is new enough.
#   RUST_IOT_TPM2_TCTI  which tcti to talk to, for a simulator or a non default node. When
#                       it is set the device checks below are skipped, exactly as they are
#                       in the tests themselves.
#
# This script applies the settings to one command. To have them apply to every cargo run
# in a checkout instead, copy .cargo/config.toml.example to .cargo/config.toml. Neither
# sets a tpm2 master secret: the tests that need one generate it themselves, and a real
# deployment puts it in a file only its owner can read and names it with
# RUST_IOT_MASTER_KEY_FILE.

set -euo pipefail

# Run from the root of the repository so the default prefix and the cargo invocation both
# work no matter where the script was called from.
cd "$(dirname "$(realpath "$0")")/.."

# The version tss-esapi-sys insists on before it will use an installation.
MINIMUM_TSS_VERSION=4.1.3
# The pkg-config module that stands in for the tpm2-tss installation as a whole.
TSS_PKG=tss2-esys

dry_run=false
case "${1:-}" in
	-n | --dry-run)
		dry_run=true
		shift
		;;
esac

# True when $1 is at least $2, comparing dotted versions numerically. Every consumer
# reads to end of input, because a pipeline that exits early would trip pipefail.
version_at_least() {
	sorted="$(printf '%s\n%s\n' "$1" "$2" | sort -V | tr '\n' ' ')"
	[ "${sorted%% *}" = "$2" ]
}

# The version of the tpm2-tss that pkg-config can see, empty when there is none.
pkg_version() {
	pkg-config --modversion "$TSS_PKG" 2>/dev/null || true
}

system_version="$(pkg_version)"

# realpath -m so that a prefix which does not exist yet still prints as the absolute path
# the user will recognize.
PREFIX="$(realpath -m "${TPM2_TSS_PATH:-tss-prefix}")"

using_prefix=false
if [ -f "$PREFIX/VERSION" ]; then
	# tss-esapi-sys reads this file to decide whether the installation is new enough and
	# refuses to use one without it, so its presence is what marks a usable prefix.
	tss_version="$(cat "$PREFIX/VERSION")"
	if ! version_at_least "$tss_version" "$MINIMUM_TSS_VERSION"; then
		echo "tpm2-tss $tss_version in $PREFIX is older than $MINIMUM_TSS_VERSION" >&2
		echo "rebuild it with: scripts/build-tpm2-tss.sh" >&2
		exit 1
	fi
	using_prefix=true
	echo "tpm2-tss $tss_version from $PREFIX"
elif [ -n "$system_version" ] && version_at_least "$system_version" "$MINIMUM_TSS_VERSION"; then
	# The installation is already on the default search paths, there is nothing to add.
	echo "tpm2-tss $system_version from the system"
else
	echo "no tpm2-tss >= $MINIMUM_TSS_VERSION in $PREFIX" >&2
	echo "pkg-config only offers: ${system_version:-nothing}" >&2
	echo "build a suitable one with: scripts/build-tpm2-tss.sh" >&2
	exit 1
fi

if [ "$using_prefix" = true ]; then
	export TPM2_TSS_PATH="$PREFIX"
	export PKG_CONFIG_PATH="$PREFIX/lib/pkgconfig${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	# Do not leave a bare entry in the path, an empty element means the current directory.
	if [ -d "$PREFIX/lib" ]; then
		export LD_LIBRARY_PATH="$PREFIX/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
	fi
fi

# Announce which tpm the suite is about to reach. A build can take a while, and the
# alternative is to spend it only to be told "TPM2 hardware not found" afterwards.
if [ -n "${RUST_IOT_TPM2_TCTI:-}" ]; then
	echo "tcti: $RUST_IOT_TPM2_TCTI"
elif [ -e /dev/tpmrm0 ] || [ -e /dev/tpm0 ]; then
	node=/dev/tpmrm0
	[ -e "$node" ] || node=/dev/tpm0
	if [ -r "$node" ]; then
		echo "tpm: $node"
	else
		echo "$node exists but $(id -un) cannot read it" >&2
		echo "join the group that owns it, then log out and in again:" >&2
		echo "  sudo usermod -aG $(stat -c %G "$node") $(id -un)" >&2
		exit 1
	fi
else
	# Not fatal: the password and aead tests are meaningful without a tpm, and they are
	# the ones that run in a default `cargo test`. The hardware tests fail loudly below.
	echo "no tpm found: there is no /dev/tpmrm0 and RUST_IOT_TPM2_TCTI is unset" >&2
	echo "the hardware tests will fail. To use a simulator instead:" >&2
	echo "  RUST_IOT_TPM2_TCTI=swtpm:host=localhost,port=2321 scripts/test-tpm2.sh" >&2
fi

cmd=(cargo test --features tpm2 --test tpm2 "$@")

if [ "$dry_run" = true ]; then
	echo "TPM2_TSS_PATH=${TPM2_TSS_PATH:-}"
	echo "PKG_CONFIG_PATH=${PKG_CONFIG_PATH:-}"
	echo "LD_LIBRARY_PATH=${LD_LIBRARY_PATH:-}"
	echo "${cmd[*]}"
	exit 0
fi

exec "${cmd[@]}"
