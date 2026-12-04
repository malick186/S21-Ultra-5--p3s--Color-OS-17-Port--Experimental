#!/usr/bin/env python3
"""Build a code-free RC9 Product overlay for two unavailable Battery Health messages."""

import argparse
import hashlib
import json
import re
import subprocess
from pathlib import Path
from xml.sax.saxutils import escape
from zipfile import ZipFile


BATTERY_SHA256 = "8ed699084d899962a8bdd29f98262e07f64b751d371acc69f4c088b0abbbc0b9"
TARGET = "com.oplus.battery"
PACKAGE = "com.codex.p3s.overlay.batteryhealth"
CONFIGURATION_COUNT = 76
REPLACEMENTS = {
    "battery_health_obtain_fail_content": "battery_health_obtain_unknown_content",
    "battery_health_obtain_fail_content_old": "battery_health_obtain_unknown_content_old",
}
MANIFEST = f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{PACKAGE}">
    <uses-sdk android:minSdkVersion="37" android:targetSdkVersion="37" />
    <application android:hasCode="false" />
    <overlay android:targetPackage="{TARGET}" android:resourcesMap="@xml/battery_health_resources"
        android:isStatic="true" android:priority="1" />
</manifest>
"""


def command(*args):
    return subprocess.run(args, check=True, text=True, capture_output=True).stdout


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def strings(dump, name):
    match = re.search(rf"^    resource 0x[\da-f]+ string/{name}\n((?:^      [^\n]*\n)+)", dump, re.M)
    if not match:
        raise ValueError(f"Missing resource {name}")
    entries = re.findall(r'^      \(([^)]*)\) "(.*)"$', match.group(1), re.M)
    if len(entries) != CONFIGURATION_COUNT or len(dict(entries)) != CONFIGURATION_COUNT:
        raise ValueError(f"Unexpected locale coverage for {name}")
    return dict(entries)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--aapt2", required=True, type=Path)
    parser.add_argument("--battery-apk", required=True, type=Path)
    parser.add_argument("--framework-res", required=True, type=Path)
    parser.add_argument("--output-dir", required=True, type=Path)
    args = parser.parse_args()

    source_hash = digest(args.battery_apk)
    if source_hash != BATTERY_SHA256:
        raise ValueError(f"Unexpected Battery APK: {source_hash}")
    aapt = args.aapt2
    if command(aapt, "dump", "overlayable", args.battery_apk).strip():
        raise ValueError("This Battery APK declares an overlayable resource policy")
    source = command(aapt, "dump", "resources", args.battery_apk)
    neutral = {}
    for original, replacement in REPLACEMENTS.items():
        neutral[original] = strings(source, replacement)
        if neutral[original].keys() != strings(source, original).keys():
            raise ValueError(f"Replacement misses a locale in {original}")

    out = args.output_dir
    out.mkdir(parents=True)
    manifest = out / "AndroidManifest.xml"
    manifest.write_text(MANIFEST, encoding="utf-8")
    resources = out / "res"
    (resources / "xml").mkdir(parents=True)
    resource_map = resources / "xml/battery_health_resources.xml"
    mappings = "\n".join(f'    <item target="string/{name}" value="@string/{name}" />' for name in neutral)
    resource_map.write_text(f"<overlay>\n{mappings}\n</overlay>\n", encoding="utf-8")
    for config in sorted(next(iter(neutral.values()))):
        values = resources / (f"values-{config}" if config else "values")
        values.mkdir()
        entries = []
        for name, localized in neutral.items():
            value = localized[config].replace("\\", "\\\\").replace('"', '\\"')
            entries.append(f'    <string name="{name}">"{escape(value)}"</string>')
        (values / "strings.xml").write_text("<resources>\n" + "\n".join(entries) + "\n</resources>\n", encoding="utf-8")

    compiled = out / "compiled.zip"
    overlay = out / "P3SBatteryHealthOverlay-unsigned.apk"
    command(aapt, "compile", "--dir", resources, "-o", compiled)
    command(aapt, "link", "--manifest", manifest, "--no-resource-deduping", "--no-resource-removal",
            "-I", args.framework_res, "-o", overlay, compiled)
    with ZipFile(overlay) as apk:
        expected = {"AndroidManifest.xml", "resources.arsc", "res/xml/battery_health_resources.xml"}
        if set(apk.namelist()) != expected or apk.testzip() is not None:
            raise ValueError("Overlay contains unexpected data or failed ZIP verification")
    overlay_dump = command(aapt, "dump", "resources", overlay)
    if any(strings(overlay_dump, name) != localized for name, localized in neutral.items()):
        raise ValueError("The packed overlay changed a translated string or locale")
    (out / "overlay-receipt.json").write_text(json.dumps({
        "battery_sha256": source_hash,
        "framework_res_sha256": digest(args.framework_res),
        "unsigned_overlay_sha256": digest(overlay),
        "install_path": "/product/overlay/P3SBatteryHealthOverlay.apk",
        "target_has_overlayable": False,
        "mappings": REPLACEMENTS,
        "matched_configurations_per_string": CONFIGURATION_COUNT,
        "authenticated_battery_code_changed": False,
    }, indent=2) + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
