#!/bin/sh
set -e

# SoftHSM ECDSA smoke test.
#
# PINs are read from the environment so they never live in this file or in git
# history. Generate fresh values first:
#   export HSM_SO_PIN="$(openssl rand -base64 12)"   # security officer pin
#   export HSM_PIN="$(openssl rand -base64 12)"      # user pin
# The pin values that used to be committed here must be considered leaked.

: "${HSM_SO_PIN:?set HSM_SO_PIN (see comment above)}"
: "${HSM_PIN:?set HSM_PIN (see comment above)}"
SHSM_PREFIX="${SHSM_PREFIX:-/home/thomas/temp/SoftHSMv2}"
SOFTHSM2_CONF="${SOFTHSM2_CONF:-$SHSM_PREFIX/softhsm2.conf}"
MODULE="${SOFTHSM2_MODULE:-$SHSM_PREFIX/src/lib/libsofthsm2.so}"
export SOFTHSM2_CONF

openssl ecparam -name secp384r1 -genkey -noout -out private.ec.key
openssl ec -in private.ec.key -pubout -out public.pem
openssl ec -inform pem -in public.pem -text -pubin

rm -f ecdsapub.key
rm -rf "$SHSM_PREFIX/tokens2"
mkdir "$SHSM_PREFIX/tokens2"
softhsm2-util --init-token --label ecdsa --so-pin "$HSM_SO_PIN" --pin "$HSM_PIN" --free
pkcs11-tool --module="$MODULE" --token-label=ecdsa --login --pin "$HSM_PIN" --id 0 --keypairgen --mechanism ECDSA-KEY-PAIR-GEN --key-type EC:secp384r1 --usage-sign --label root_key
pkcs11-tool --module="$MODULE" --token-label=ecdsa --login --pin "$HSM_PIN" --list-objects
pkcs11-tool --module="$MODULE" --token-label=ecdsa --login --pin "$HSM_PIN" --id 0 --label root_key --read-object --type pubkey -o ecdsapub.key

hd ecdsapub.key
openssl ec -inform der -in ecdsapub.key -text -pubin

dd if=/dev/random of=./data.bin count=1023

openssl dgst -sha384 -binary data.bin > hash.bin

rm -f ./sig.bin
pkcs11-tool --module="$MODULE" --token-label=ecdsa --login --pin "$HSM_PIN" --id 0 --label root_key --mechanism ECDSA --sign -o sig.bin -i hash.bin --signature-format openssl
pkcs11-tool --module="$MODULE" --token-label=ecdsa --login --pin "$HSM_PIN" --id 0 --label root_key --mechanism ECDSA --sign -o sig2.bin -i hash.bin --signature-format openssl
hd ./sig.bin
hd ./sig2.bin
openssl pkeyutl -verify -in hash.bin -sigfile sig.bin -inkey ecdsapub.key -pubin
openssl dgst -sha384 -verify ecdsapub.key -signature sig.bin data.bin

openssl pkeyutl -verify -in hash.bin -sigfile sig2.bin -inkey ecdsapub.key -pubin
openssl dgst -sha384 -verify ecdsapub.key -signature sig2.bin data.bin
