#!/usr/bin/env python3
"""Build the Samsung panel calibration as a guarded RC9 Product update."""

import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
SDK = Path("/opt/codex-rom/p3s-codec-sdk")
PACKAGE = "com.codex.p3s.overlay.displaygeometry"
APK = "P3SDisplayGeometryOverlay.apk"
LABEL = "display-geometry-product"
SOURCE = "a028b62b31d38cdf4a067efe80ff0cce131d691927e49f1462ef7249a8da027d"
FRAMEWORK = "2604e051de1c661769a246be4b08d2ce198da075cf7b2c55acf220843a7abe5e"
COMPANIONS = {
    "system": "2ed4ff3ad4930d46e2ca16d475472c7eafe10ef1b95b6d309b17947c93fbde70",
    "system_ext": "865e58137aa229ab10ac1d9783f27b1316a8da3f15dfa739044607e11686f57b",
    "odm": "a9fd728c4f9cde05683002ebb1f1fa948bb33139ce833be5eed785b631043793",
    "vendor": "f0e5efb11705c3e53f1a7c21ad60875b31fbe613470c32544c454238fe38c134",
    "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
}
PHYSICAL = {
    "boot": "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9",
    "recovery": "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01",
    "vendor_boot": "dd16d1ce2a9bc49f513bc2b619575f527acc94d50d00fd4828e48ad56b0aca9c",
}
CUTOUT = "M 0, 0 H -10.4 V 26.66666666666667 H 10.4 V 0 H 0 Z @dp"
TARGETS = {
    "string/config_mainBuiltInDisplayCutout": "string/p3s_cutout",
    "string/config_mainBuiltInDisplayCutoutRectApproximation": "string/p3s_cutout",
    "dimen/rounded_corner_radius": "dimen/p3s_radius",
    "dimen/rounded_corner_radius_top": "dimen/p3s_radius",
    "dimen/rounded_corner_radius_bottom": "dimen/p3s_radius",
    "dimen/status_bar_height_portrait": "dimen/p3s_status_bar",
}


def command(*args):
    return subprocess.check_output(args, text=True)


def build_overlay(args):
    aapt = SDK / "aapt2"
    donor = command(aapt, "dump", "resources", args.donor)
    samsung = command(aapt, "dump", "resources", args.samsung)
    for expected in (CUTOUT, "38.000000dp", "5.029999mm"):
        if expected not in samsung:
            raise ValueError(f"Missing Samsung calibration value {expected!r}")
    portrait = donor.split(" dimen/status_bar_height_portrait\n", 1)[1].split("    type", 1)[0]
    qualifiers = re.findall(r"^[ \t]+\((sw\d+dp)\)", portrait, re.M)
    if not qualifiers:
        raise ValueError("Missing donor status bar configurations")

    out = args.output
    out.mkdir()
    manifest = out / "AndroidManifest.xml"
    manifest.write_text(f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{PACKAGE}">
    <uses-sdk android:minSdkVersion="37" android:targetSdkVersion="37" />
    <application android:hasCode="false" />
    <overlay android:targetPackage="android" android:resourcesMap="@xml/display_resources"
        android:isStatic="true" android:priority="9999" />
</manifest>
""", encoding="utf-8")
    res = out / "res"
    (res / "values").mkdir(parents=True)
    (res / "xml").mkdir()
    status = '<dimen name="p3s_status_bar">5.03mm</dimen>'
    (res / "values/config.xml").write_text(
        f'<resources><string name="p3s_cutout" translatable="false">{CUTOUT}</string>'
        f'<dimen name="p3s_radius">38dp</dimen>{status}</resources>\n', encoding="utf-8")
    for qualifier in qualifiers:
        folder = res / f"values-{qualifier}"
        folder.mkdir()
        (folder / "status.xml").write_text(f"<resources>{status}</resources>\n", encoding="utf-8")
    items = "".join(f'    <item target="{name}" value="@{value}" />\n' for name, value in TARGETS.items())
    (res / "xml/display_resources.xml").write_text(f"<overlay>\n{items}</overlay>\n", encoding="utf-8")

    compiled = out / "compiled.zip"
    unsigned = out / "display-unsigned.apk"
    signed = out / APK
    command(aapt, "compile", "--dir", res, "-o", compiled)
    command(aapt, "link", "--manifest", manifest, "--no-resource-deduping", "--no-resource-removal",
            "-I", args.framework, "-o", unsigned, compiled)
    keys = PROJECT / "owner-signing"
    signer = SDK / "apksigner"
    with tempfile.TemporaryDirectory(prefix="rc9-display-sign-") as folder:
        key = Path(folder) / "owner.pk8"
        command("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", keys / "package.pem", "-outform", "DER",
                "-out", key)
        command(signer, "sign", "--key", key, "--cert", keys / "package.x509.pem",
                "--v4-signing-enabled", "false", "--out", signed, unsigned)
    verify_overlay(signed, out)


def verify_overlay(signed, out):
    signer = SDK / "apksigner"
    aapt = SDK / "aapt2"
    proof = command(signer, "verify", "--verbose", "--print-certs", signed)
    if "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57" not in proof:
        raise ValueError("APK signer differs from the RC9 owner certificate")
    with ZipFile(signed) as archive:
        payload = {"AndroidManifest.xml", "resources.arsc", "res/xml/display_resources.xml"}
        signature = {"META-INF/OWNER.SF", "META-INF/OWNER.RSA", "META-INF/MANIFEST.MF"}
        entries = set(archive.namelist())
        if entries not in (payload, payload | signature) or archive.testzip() is not None:
            raise ValueError("Display overlay has unexpected APK members")
    (out / "apk-proof.txt").write_text(proof + command(aapt, "dump", "resources", signed), encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    for mode, fields in (("overlay", ("framework", "donor", "samsung", "output")),
                         ("image", ("source", "updater", "output", "idmap-proof"))):
        stage = modes.add_parser(mode)
        for field in fields:
            stage.add_argument(f"--{field}", required=True, type=Path)
    args = parser.parse_args()
    image = runpy.run_path(str(HERE / "stage-rc9-battery-health-product.py"))
    guards = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
    release = PROJECT / "boot-log-diagnostic"
    mounts = runpy.run_path(str(release / "package-rc9-native-lru-product.py"))["MOUNTS"]
    packages = runpy.run_path(str(release / "package-rc9-launcher-unirender.py"))
    digest = image["digest"]
    if args.mode == "overlay":
        if digest(args.framework) != FRAMEWORK:
            raise ValueError("Expected the running RC9 framework")
        build_overlay(args)
        return
    if digest(args.source) != SOURCE:
        raise ValueError("Expected the running RC9 Product image")
    apk = args.output / APK
    verify_overlay(apk, args.output)
    idmap_dump = args.idmap_proof.read_text(encoding="utf-8-sig")
    if f"{digest(apk)}  /data/local/tmp/rc9-display-geometry.apk" not in idmap_dump.splitlines():
        raise ValueError("Native idmap proof is for a different APK")
    mapped = set(re.findall(r"\((\S+) -> \S+\)$", idmap_dump.partition("Mapping:\n")[2], re.M))
    if mapped != set(TARGETS):
        raise ValueError(f"Unexpected native idmap mappings {mapped!r}")

    image["stage"](args.source, apk, args.output, source_sha=SOURCE, overlay_sha=digest(apk),
                   target=Path("overlay") / APK, core_bytes=163_598_336)
    receipt = json.loads((args.output / "product-receipt.json").read_bytes())
    block, size = image["BLOCK"], image["IMAGE_BYTES"]

    def validate_delta(ranges, _positions, actual_block):
        actual = [index for start, end in ranges for index in range(start, end)]
        if actual_block != block or actual != receipt["changed_blocks"]:
            raise ValueError("Product transfer differs from the verified display overlay delta")

    def guard(before, after):
        return guards["PROFILE"]["guard"](before, after, size, COMPANIONS, partition="product",
                                          mount_pattern=mounts, description="RC9 Samsung display calibration",
                                          physical_companions=PHYSICAL)

    packages["build_pair"](args.updater, args.source, args.output / "product.img", args.output,
                           partition="product", label=LABEL, expected_hashes=(SOURCE, receipt["product_sha256"]),
                           image_bytes=size, mount_pattern=mounts, validate_delta=validate_delta,
                           guard_factory=guard, companion_hashes=COMPANIONS, include_preflight=True, reproducible=True)


if __name__ == "__main__":
    main()
