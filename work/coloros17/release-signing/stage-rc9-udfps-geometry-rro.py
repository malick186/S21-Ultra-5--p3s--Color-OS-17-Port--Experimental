#!/usr/bin/env python3
"""Stage a code-free Product overlay for the verified p3s fingerprint geometry."""

import argparse
from hashlib import file_digest
import json
from pathlib import Path
import re
import subprocess
from zipfile import ZipFile


FRAMEWORK_SHA256 = "2604e051de1c661769a246be4b08d2ce198da075cf7b2c55acf220843a7abe5e"
GEOMETRY_SOURCE = (
    "https://github.com/Exy2100-LOS/android_device_samsung_p3s/blob/lineage-20/"
    "overlay/frameworks/base/core/res/res/values/config.xml#L1285-L1289"
)
GEOMETRY_SOURCE_BLOB_SHA1 = "fda8493fd1ea4dc710b158e7f7330eea0c53e4ab"
GEOMETRY = (720, 2400, 150)
RESOURCE = "config_udfps_sensor_props"
PACKAGE = "com.codex.p3s.overlay.udfpsgeometry"
APK = "P3SUdfpsGeometryOverlay.apk"
MANIFEST = f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{PACKAGE}">
    <uses-sdk android:minSdkVersion="37" android:targetSdkVersion="37" />
    <application android:hasCode="false" />
    <overlay android:targetPackage="android" android:resourcesMap="@xml/udfps_resources"
        android:isStatic="true" android:priority="1" />
</manifest>
"""


def command(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def array(dump):
    match = re.search(rf"^    resource 0x[\da-f]+ array/{RESOURCE}\b[^\n]*\n((?:^      [^\n]*\n)+)",
                      dump, re.M)
    if match is None:
        raise ValueError(f"Missing {RESOURCE} resource")
    return match.group(1)


def check_apk(aapt, overlay):
    with ZipFile(overlay) as apk:
        expected = {"AndroidManifest.xml", "resources.arsc", "res/xml/udfps_resources.xml"}
        if set(apk.namelist()) != expected or apk.testzip() is not None:
            raise ValueError("Overlay carries unexpected files or failed ZIP verification")
    packed_array = array(command(aapt, "dump", "resources", overlay))
    value_list = re.search(r"^        \[(-?\d+(?:, -?\d+)*)\]$", packed_array, re.M)
    values = tuple(map(int, value_list.group(1).split(", "))) if value_list else ()
    if values != GEOMETRY:
        raise ValueError(f"Packed coordinates differ from the verified geometry: {packed_array!r}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aapt2", required=True, type=Path)
    parser.add_argument("--framework-res", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()

    aapt = args.aapt2
    framework = args.framework_res
    if digest(framework) != FRAMEWORK_SHA256:
        raise ValueError("Expected the exact RC9 framework-res APK")
    if command(aapt, "dump", "overlayable", framework).strip():
        raise ValueError("Unexpected overlayable declarations in framework-res")
    source = array(command(aapt, "dump", "resources", framework)).strip()
    if not re.fullmatch(r"\(\) \(array\) size=0\n        \[\]", source):
        raise ValueError(f"Expected the empty RC9 fingerprint geometry fallback, found {source!r}")

    out = args.output_dir
    out.mkdir(parents=True)
    manifest = out / "AndroidManifest.xml"
    manifest.write_text(MANIFEST, encoding="utf-8")
    resources = out / "res"
    (resources / "values").mkdir(parents=True)
    (resources / "xml").mkdir()
    items = "".join(f"        <item>{value}</item>\n" for value in GEOMETRY)
    (resources / "values/config.xml").write_text(
        f'<resources>\n    <integer-array name="{RESOURCE}" translatable="false">\n'
        f"{items}    </integer-array>\n</resources>\n", encoding="utf-8")
    (resources / "xml/udfps_resources.xml").write_text(
        f'<overlay>\n    <item target="array/{RESOURCE}" value="@array/{RESOURCE}" />\n</overlay>\n',
        encoding="utf-8")

    compiled = out / "compiled.zip"
    overlay = out / "P3SUdfpsGeometryOverlay-unsigned.apk"
    command(aapt, "compile", "--dir", resources, "-o", compiled)
    command(aapt, "link", "--manifest", manifest, "--no-resource-deduping", "--no-resource-removal",
            "-I", framework, "-o", overlay, compiled)
    check_apk(aapt, overlay)
    (out / "overlay-receipt.json").write_text(json.dumps({
        "framework_res_sha256": FRAMEWORK_SHA256,
        "geometry_source": GEOMETRY_SOURCE,
        "geometry_source_blob_sha1": GEOMETRY_SOURCE_BLOB_SHA1,
        "resource": f"android:array/{RESOURCE}",
        "geometry_pixels_at_1440x3200": GEOMETRY,
        "target_has_overlayable": False,
        "unsigned_overlay_sha256": digest(overlay),
        "install_path": f"/product/overlay/{APK}",
    }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
