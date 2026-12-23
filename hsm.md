SoftHSM `pkcs11-tool` examples. Set `HSM_PIN` in the environment first - never put
real PINs in committed files; the pin that used to appear here is considered leaked.

`SOFTHSM2_CONF=./softhsm2.conf pkcs11-tool --module=./src/lib/libsofthsm2.so --token-label=ecdsa --login --pin "$HSM_PIN" --keypairgen --mechanism ECDSA-KEY-PAIR-GEN --key-type EC:secp384r1 --usage-sign --label root_key --id 0`
`SOFTHSM2_CONF=./softhsm2.conf pkcs11-tool --module=./src/lib/libsofthsm2.so --token-label=ecdsa --login --pin "$HSM_PIN" --read-object --type pubkey --id 0 -o ecdsapub.key`

`SOFTHSM2_CONF=./softhsm2.conf pkcs11-tool --module=./src/lib/libsofthsm2.so --token-label=ecdsa --login --pin "$HSM_PIN" --mechanism ECDSA --sign --id 0 -o sig.bin -i data.bin --signature-format openssl`
