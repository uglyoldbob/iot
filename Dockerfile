# Canonical build environment for rust-iot binaries. Its one job is a low libc
# requirement: it builds against musl rather than the host glibc, so one set of
# artifacts runs on old and new hosts alike. (The ubuntu:bionic base this
# replaces was end of life and did not build anything at all; Dockerfile2 and
# Dockerfile3 were the scratch experiments this consolidates.)
#
# Usage:
#   docker build -t rust-iot-build .
#
# The build itself runs inside the image; copy the finished binaries out with:
#
#   id=$(docker create rust-iot-build)
#   docker cp "$id:/src/target/release/rust-iot" .
#   docker cp "$id:/src/target/release/rust-iot-construct" .
#   docker cp "$id:/src/target/release/rust-iot-destroy" .
#   docker rm "$id"
#
# To iterate against your own checkout instead of a baked-in copy, mount it
# somewhere else than /src and build there:
#
#   docker run -v "$PWD":/work -it rust-iot-build
#   # cd /work && cargo build --release
FROM rust:1-alpine

# Link against the shared musl the way a distribution build does; the point of
# this image is the old stable libc baseline, not a fully static binary (which
# is what the musl experiments this file replaces were reaching for with
# -crt-static off).
ENV RUSTFLAGS=-Ctarget-feature=-crt-static

# node and npm feed the wasm key generator through build.rs; pcsc-lite-dev is
# the smartcard feature. The mysql and sqlite backends need nothing system side.
RUN apk add --no-cache \
        ca-certificates \
        git \
        curl \
        pkgconf \
        nodejs \
        npm \
        pcsc-lite-dev \
        clang \
        make \
        g++ \
        linux-headers \
        musl-dev

# Pinned to match the ci workflow: the web content the binaries ship is only
# reproducible if the tool that generates it is pinned too.
RUN cargo install wasm-pack --version 0.13.1

WORKDIR /src

# The .dockerignore keeps this copy to the sources that actually matter, and
# cargo then fetches its (pinned, see Cargo.lock) dependencies.
COPY . .
RUN cargo build --release

CMD ["/bin/sh"]
