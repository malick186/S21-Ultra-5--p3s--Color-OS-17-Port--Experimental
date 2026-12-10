#!/usr/bin/env bash
set -euo pipefail

here=$(dirname "$(realpath "$0")")
release=$(realpath "$1")
sdk=$(realpath "$2")
tools=$(realpath "$3")
cert=$(realpath "$4")
key=$(realpath "$5")
output="$release/additive-routing/apks/EpdgService-lifecycle-offline.apk"
test ! -e "$output"
scratch=$(mktemp -d -t rc9-ims-apk.XXXXXXXX)
mkdir "$scratch/classes" "$scratch/dex"
sources="$here/routing/com/p3s/epdg"
javac --release 8 -cp "$sdk/android.jar" -d "$scratch/classes" \
    "$sources/"{RoutingClient,ErisAppBridge,ErisEventJoin}.java
jar cf "$scratch/helpers.jar" -C "$scratch/classes" com
"$sdk/d8" --min-api 34 --lib "$sdk/android.jar" --output "$scratch/dex" "$scratch/helpers.jar"
java -cp "$tools/apktool.jar" com.android.tools.smali.baksmali.Main disassemble \
    "$scratch/dex/classes.dex" -o "$scratch/helper-smali"
python3 "$here/redirect-epdg-routing.py" "$release/work/EpdgService/smali" \
    "$scratch/helper-smali" "$scratch/app" --lifecycle
java -cp "$tools/apktool.jar" com.android.tools.smali.smali.Main assemble \
    --api 29 "$scratch/app" -o "$scratch/classes.dex"
java -cp "$tools/apktool.jar" com.android.tools.smali.baksmali.Main disassemble \
    -o "$scratch/checked" "$scratch/classes.dex"
test -f "$scratch/checked/com/p3s/epdg/ErisAppBridge.smali"
base="$release/additive-routing/apks/EpdgService-separate-uid-offline.apk"
python3 - "$base" "$scratch/classes.dex" "$scratch/unsigned.apk" <<'PY'
import sys
import zipfile
from pathlib import Path

base, dex, output = sys.argv[1:]
with zipfile.ZipFile(base) as source, zipfile.ZipFile(output, "x") as target:
    if source.namelist().count("classes.dex") != 1:
        raise ValueError("The verified Samsung ePDG APK does not have a unique classes.dex")
    for entry in source.infolist():
        if entry.filename.startswith("META-INF/") and entry.filename.upper().endswith((".SF", ".RSA", ".DSA", ".EC", ".MF")):
            continue
        blob = Path(dex).read_bytes() if entry.filename == "classes.dex" else source.read(entry)
        target.writestr(entry, blob)
PY
"$tools/zipalign" -f -p 4 "$scratch/unsigned.apk" "$scratch/aligned.apk"
"$sdk/apksigner" sign --key "$key" --cert "$cert" --v1-signing-enabled false \
    --v2-signing-enabled true --v3-signing-enabled true --v4-signing-enabled false \
    --out "$scratch/signed.apk" "$scratch/aligned.apk"
"$sdk/apksigner" verify --verbose --print-certs "$scratch/signed.apk" |
    grep -E 'Verified using v[23]|certificate SHA-256'
"$tools/zipalign" -c -p 4 "$scratch/signed.apk"
cp "$scratch/signed.apk" "$output"
sha256sum "$output"
