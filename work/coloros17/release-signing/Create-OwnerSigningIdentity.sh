#!/usr/bin/env bash
set -euo pipefail
umask 077

dest=$(realpath -- "${1:?Pass the local ACL-restricted signing directory}")
[[ -d $dest ]]
for name in package.pem package.x509.pem top.pem child.pem runtime-avb.pem runtime-container.pem runtime-container.pk8 runtime-container.x509.pem; do
    if [[ -e $dest/$name ]]; then
        printf 'An identity already exists at %s; leaving it in place.\n' "$dest/$name" >&2
        exit 1
    fi
done
scratch=$(mktemp -d -- "$dest/.generate.XXXXXXXX")
cleanup() {
    rm -f -- "$scratch"/{package.pem,package.x509.pem,top.pem,child.pem,runtime-avb.pem,runtime-container.pem,runtime-container.pk8,runtime-container.x509.pem}
    rmdir -- "$scratch"
}
trap cleanup EXIT
for name in package top child runtime-avb runtime-container; do
    openssl genpkey -quiet -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$scratch/$name.pem"
    openssl pkey -check -noout -in "$scratch/$name.pem" >/dev/null
done
for name in package runtime-container; do
    case $name in
        package) subject='SM-G998B Owner Recovery OTA' ;;
        runtime-container) subject='SM-G998B Owner Runtime APEX' ;;
    esac
    openssl req -new -x509 -key "$scratch/$name.pem" -out "$scratch/$name.x509.pem" \
        -subj "/CN=$subject" -days 3650 -sha256 \
        -addext 'basicConstraints=critical,CA:FALSE' -addext 'keyUsage=critical,digitalSignature'
    cmp -s <(openssl pkey -in "$scratch/$name.pem" -pubout) \
        <(openssl x509 -in "$scratch/$name.x509.pem" -pubkey -noout)
done
openssl pkcs8 -in "$scratch/runtime-container.pem" -topk8 -nocrypt -outform DER \
    -out "$scratch/runtime-container.pk8"
cmp -s <(openssl pkey -in "$scratch/runtime-container.pk8" -inform DER -pubout) \
    <(openssl x509 -in "$scratch/runtime-container.x509.pem" -pubkey -noout)
for path in "$scratch"/*; do
    mv --no-clobber -- "$path" "$dest/"
    [[ ! -e $path ]]
done
printf 'Owner recovery certificate SHA-256 (public)\n'
openssl x509 -in "$dest/package.x509.pem" -outform DER | sha256sum
