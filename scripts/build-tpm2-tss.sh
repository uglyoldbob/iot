#!/usr/bin/env bash
#
# Build and install tpm2-tss into a private prefix, for use with the "tpm2" cargo
# feature.
#
# The tpm2 feature needs tpm2-tss >= 4.1.3, which is newer than most distributions
# ship, so the libraries are built here and pointed at with TPM2_TSS_PATH.
#
# Why not use the "bundled" feature of tss-esapi instead: its build script statically
# links tss2-tcti-device, tss2-tcti-swtpm and tss2-tcti-mssim into the same binary, and
# every one of those exports Tss2_Tcti_Info, so linking fails with
# "duplicate symbol: Tss2_Tcti_Info". Probing an installation instead links only
# tss2-sys/esys/mu/tctildr and loads the TCTIs dynamically at runtime.
#
# Usage:
#   scripts/build-tpm2-tss.sh [prefix]
#
# Then build with:
#   TPM2_TSS_PATH=<prefix> PKG_CONFIG_PATH=<prefix>/lib/pkgconfig \
#       cargo test --features tpm2 --test tpm2
#
# or just let scripts/test-tpm2.sh work out all of that for you.
#
# The default prefix is tss-prefix at the top of the checkout: git ignored like the target
# directory, but outside it, so `cargo clean` does not take the installation away and
# break the next --all-features build. Anything shared between projects should use a
# prefix outside the source tree instead, for example "$HOME/.local".
#
# Environment:
#   TSS_VERSION  the tpm2-tss version to build (default 4.1.3)
#   TSS_SOURCE   an existing tpm2-tss source tree to use instead of downloading one
#   JOBS         parallelism for make (default: number of cpus)

set -euo pipefail

VERSION="${TSS_VERSION:-4.1.3}"
PREFIX="$(realpath -m "${1:-tss-prefix}")"
JOBS="${JOBS:-$(nproc)}"

for tool in autoconf automake libtoolize autoreconf pkg-config make gcc; do
	if ! command -v "$tool" >/dev/null 2>&1; then
		echo "missing required tool: $tool" >&2
		echo "on debian/ubuntu: sudo apt-get install autoconf automake libtool pkg-config build-essential libjson-c-dev libssl-dev libcurl4-openssl-dev" >&2
		exit 1
	fi
done

# tpm2-tss wants libjson-c, which some distributions install as 'json-c.pc' rather than
# the 'libjson-c.pc' that it looks for. synthesise one in a throwaway directory if it is
# not already visible.
PKGDIR="$(mktemp -d)"
trap 'rm -rf "$PKGDIR"' EXIT
if ! pkg-config --exists libjson-c; then
	if pkg-config --exists json-c; then
		echo "libjson-c.pc not found, aliasing json-c.pc"
		pkg-config --variable=prefix json-c >/dev/null
		sed -e 's/^Name: .*/Name: libjson-c/' \
			"$(pkg-config --variable=pcfiledir json-c)/json-c.pc" >"$PKGDIR/libjson-c.pc"
		export PKG_CONFIG_PATH="$PKGDIR${PKG_CONFIG_PATH:+:$PKG_CONFIG_PATH}"
	else
		echo "libjson-c development files are required" >&2
		exit 1
	fi
fi

if [ -n "${TSS_SOURCE:-}" ]; then
	SRC="$(realpath "$TSS_SOURCE")"
	echo "using existing source tree $SRC"
else
	BUILDDIR="$(mktemp -d)"
	trap 'rm -rf "$BUILDDIR" "$PKGDIR"' EXIT
	SRC="$BUILDDIR/tpm2-tss"
	echo "downloading tpm2-tss $VERSION"
	git clone --depth 1 --branch "$VERSION" \
		https://github.com/tpm2-software/tpm2-tss.git "$SRC"
fi

if [ ! -f "$SRC/configure" ]; then
	echo "running bootstrap"
	(cd "$SRC" && ./bootstrap)
fi

# A separate build directory keeps the source tree usable for other configurations,
# which matters when it is a cached checkout.
OBJDIR="$PREFIX/build-tpm2-tss-$VERSION"
rm -rf "$OBJDIR"
mkdir -p "$OBJDIR"
cd "$OBJDIR"

echo "configuring for prefix $PREFIX"
"$SRC/configure" \
	--prefix="$PREFIX" \
	--disable-static \
	--enable-shared \
	--disable-unit \
	--disable-integration \
	--disable-tcti-i2c-ftdi \
	--disable-tcti-i2c-helper \
	--disable-tcti-spi-ftdi \
	--disable-tcti-spi-helper \
	--disable-tcti-pcap \
	--disable-tcti-resource \
	--disable-doxygen-doc \
	--without-systemd \
	--with-crypto=ossl

make -j"$JOBS"
make install

# tss-esapi-sys reads this to decide whether the installation is new enough, and
# refuses to use one that has no VERSION file.
echo "$VERSION" >"$PREFIX/VERSION"

echo
echo "installed tpm2-tss $VERSION in $PREFIX"
echo "shared libraries:"
ls "$PREFIX"/lib/libtss2-*.so 2>/dev/null | sed 's/^/  /'
echo
echo "now run the tests with:"
echo "  TPM2_TSS_PATH=\"$PREFIX\" scripts/test-tpm2.sh"
echo
echo "or build by hand (LD_LIBRARY_PATH is needed at run time as well, so that the"
echo "libraries below are used instead of any older tpm2-tss the distribution installed):"
echo "  export TPM2_TSS_PATH=\"$PREFIX\""
echo "  export PKG_CONFIG_PATH=\"$PREFIX/lib/pkgconfig\${PKG_CONFIG_PATH:+:\$PKG_CONFIG_PATH}\""
echo "  export LD_LIBRARY_PATH=\"$PREFIX/lib\${LD_LIBRARY_PATH:+:\$LD_LIBRARY_PATH}\""
echo "  cargo test --features tpm2 --test tpm2"
