#!/usr/bin/env bash
# Host-only package build. Private signing keys are kept outside the archive.
set -euo pipefail
umask 077

project=${1:?Pass the local p3s project}
configuration=${2:?Pass the exact staged signing configuration}
avbtool=${3:?Pass the verified local AOSP avbtool}
output=${4:?Pass the signed development ZIP path}
stage=${5:?Pass an unused output directory for small AVB metadata and tails}
tools=$(cd -- "$(dirname -- "$0")" && pwd)
keys=${6:?Pass the existing separately stored signing identities}

[[ -d $keys && $keys != "$stage" ]] || { echo 'Use a separate private key directory.' >&2; exit 1; }
for name in top.pem child.pem package.pem package.x509.pem; do
    [[ -s $keys/$name ]] || { echo 'The selected owner signing identity set is incomplete.' >&2; exit 1; }
done
python3 -B "$tools/avb-components.py" "$project" "$configuration" "$avbtool" "$keys/top.pem" "$keys/child.pem" "$stage"
python3 -B "$tools/build-signed-package.py" "$stage/package-source-plan.json" \
    "$keys/package.pem" "$keys/package.x509.pem" "$output" --liblp-tools "$(dirname -- "$avbtool")"
