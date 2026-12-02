#!/usr/bin/env bash
set -euo pipefail

runtime_dir=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)
payload=${1:?pass the readback-verified runtime payload}
output=${2:?pass a new directory for the signed host fixture}
donor="$runtime_dir/../validation/vintf-vndk30/donor-com.android.runtime.apex"

umask 077
fixture_keys=$(mktemp -d /tmp/p3s-runtime-apex-test.XXXXXXXX)
trap 'rm -f -- "$fixture_keys/payload.pem" "$fixture_keys/container.pem" "$fixture_keys/container.pk8" "$fixture_keys/container.x509.pem"; rmdir -- "$fixture_keys"' EXIT
openssl genrsa -out "$fixture_keys/payload.pem" 4096
openssl genrsa -out "$fixture_keys/container.pem" 2048
openssl req -new -x509 -key "$fixture_keys/container.pem" -out "$fixture_keys/container.x509.pem" \
    -days 60 -subj '/CN=p3s offline runtime fixture/'
openssl pkcs8 -topk8 -nocrypt -in "$fixture_keys/container.pem" -outform DER -out "$fixture_keys/container.pk8"

python3 -B "$runtime_dir/sign-runtime.py" "$payload" "$donor" "$fixture_keys/payload.pem" \
    "$fixture_keys/container.pk8" "$fixture_keys/container.x509.pem" "$output"
