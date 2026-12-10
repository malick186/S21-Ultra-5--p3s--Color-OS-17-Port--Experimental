#!/usr/bin/env python3
"""Match the visible RC9 SystemUI decorations to the SM-G998B panel."""

import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
GEOMETRY = runpy.run_path(str(HERE / "stage-rc9-display-geometry.py"))
PROJECT, SDK, command = (GEOMETRY[name] for name in ("PROJECT", "SDK", "command"))
IMAGE = runpy.run_path(str(HERE / "stage-rc9-battery-health-product.py"))
DIGEST = IMAGE["digest"]
PRODUCT = "c11d32d1c93a7910dbf150d146051e010b2415e7f93029cf9680f86a54339e21"
FIRST_TRIAL = "dcce39ef2d97cd8755de075bb634d6a6876d61791033f6f8261286e42e1fabb0"
OPLUS = "47e24c709363ccdce24bfce5faaaa4b0fb266f2da64f77211d7b1a8d41645926"
LABEL = "display-decoration-product"
OWNER = "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57"
FILL = "bool/config_fillMainBuiltInDisplayCutout"
MASK = "P3SPhysicalCutoutOverlay.apk"
CORNERS = "P3SVisualCornersOverlay.apk"
RADIUS = 38
# Paint the part of each corner outside the calibrated quarter circle.
CORNER_PATHS = {
    "top_left": "M 0,0 H 38 A 38,38 0 0,0 0,38 Z",
    "top_right": "M 38,0 V 38 A 38,38 0 0,0 0,0 Z",
    "bottom_left": "M 0,38 V 0 A 38,38 0 0,0 38,38 Z",
    "bottom_right": "M 38,38 H 0 A 38,38 0 0,0 38,0 Z",
}
CORNER_TARGETS = {
    f"drawable/oplus_rc_{name}{variant}": f"drawable/p3s_{name}"
    for name in CORNER_PATHS for variant in ("", "_BOE", "_P_3", "_P_7", "_TM")
}


def build_apk(work, key, filename, package, target_package, framework, mappings, resources):
    staging = work / package
    staging.mkdir()
    res = staging / "res"
    files = dict(resources)
    items = "".join(f'    <item target="{name}" value="@{value}" />\n' for name, value in mappings.items())
    files["xml/decorations.xml"] = f"<overlay>\n{items}</overlay>\n"
    for relative, content in files.items():
        path = res / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    manifest = staging / "AndroidManifest.xml"
    manifest.write_text(f"""<manifest xmlns:android="http://schemas.android.com/apk/res/android" package="{package}">
    <uses-sdk android:minSdkVersion="37" android:targetSdkVersion="37"/>
    <application android:hasCode="false"/>
    <overlay android:targetPackage="{target_package}" android:resourcesMap="@xml/decorations"
        android:isStatic="true" android:priority="9999"/>
</manifest>
""", encoding="utf-8")
    aapt = SDK / "aapt2"
    compiled = staging / "compiled.zip"
    unsigned = staging / "unsigned.apk"
    signed = work / filename
    command(aapt, "compile", "--dir", res, "-o", compiled)
    command(aapt, "link", "--manifest", manifest, "-I", framework, "--no-resource-deduping",
            "--no-resource-removal", "-o", unsigned, compiled)
    command(SDK / "apksigner", "sign", "--key", key, "--cert", PROJECT / "owner-signing/package.x509.pem",
            "--v1-signing-enabled", "false", "--v4-signing-enabled", "false", "--out", signed, unsigned)
    verify_apk(signed)


def verify_apk(apk):
    signature = command(SDK / "apksigner", "verify", "--verbose", "--print-certs", apk)
    if OWNER not in signature or "Verified using v3 scheme (APK Signature Scheme v3): true" not in signature:
        raise ValueError("Unexpected decoration overlay signer or signature scheme")
    with ZipFile(apk) as archive:
        if archive.testzip() is not None or any(name.endswith(".dex") for name in archive.namelist()):
            raise ValueError("Decoration overlay must be a valid code-free APK")


def build_overlays(args):
    if DIGEST(args.framework) != GEOMETRY["FRAMEWORK"] or DIGEST(args.oplus) != OPLUS:
        raise ValueError("Unexpected running RC9 resource packages")
    args.output.mkdir()
    corners = {
        f"drawable-xxhdpi/p3s_{name}.xml": (
            '<vector xmlns:android="http://schemas.android.com/apk/res/android" '
            f'android:width="{RADIUS}dp" android:height="{RADIUS}dp" '
            f'android:viewportWidth="{RADIUS}" android:viewportHeight="{RADIUS}">'
            f'<path android:fillColor="#ff000000" android:pathData="{path}"/></vector>\n'
        ) for name, path in CORNER_PATHS.items()
    }
    with tempfile.TemporaryDirectory(prefix="rc9-decor-sign-") as folder:
        key = Path(folder) / "owner.pk8"
        command("openssl", "pkcs8", "-topk8", "-nocrypt", "-in", PROJECT / "owner-signing/package.pem",
                "-outform", "DER", "-out", key)
        build_apk(args.output, key, MASK, "com.codex.p3s.overlay.physicalcutout", "android", args.framework,
                  {FILL: "bool/p3s_fill_cutout"},
                  {"values/display.xml": '<resources><bool name="p3s_fill_cutout">false</bool></resources>\n'})
        build_apk(args.output, key, CORNERS, "com.codex.p3s.overlay.visualcorners", "oplus", args.framework,
                  CORNER_TARGETS, corners)


def verify_idmap(proof, apk, targets):
    lines = proof.read_text(encoding="utf-8-sig")
    if f"{DIGEST(apk)}  /data/local/tmp/{apk.name}" not in lines.splitlines():
        raise ValueError(f"Native idmap proof is for a different APK than {apk.name}")
    names = set(re.findall(r"\((\S+) -> \S+\)$", lines, re.M))
    if names != set(targets):
        raise ValueError(f"Unexpected idmap mappings for {apk.name}: {names!r}")


def package(args):
    if DIGEST(args.source) != PRODUCT:
        raise ValueError("Expected RC9 Product with the verified Samsung safe-area geometry")
    if args.live_trial is not None and DIGEST(args.live_trial) != FIRST_TRIAL:
        raise ValueError("Unexpected installed RC9 display decoration trial")
    installed = args.live_trial or args.source
    final = args.output
    mask, corners = (final / name for name in (MASK, CORNERS))
    for artifact, targets in ((mask, {FILL}), (corners, CORNER_TARGETS)):
        verify_apk(artifact)
        verify_idmap(final / (artifact.stem + "-idmap.txt"), artifact, targets)

    with tempfile.TemporaryDirectory(prefix="rc9-display-mask-") as folder:
        first = Path(folder)
        IMAGE["stage"](args.source, mask, first, source_sha=PRODUCT, overlay_sha=DIGEST(mask),
                       target=Path("overlay") / MASK, core_bytes=163_622_912)
        receipt = json.loads((first / "product-receipt.json").read_bytes())
        IMAGE["stage"](first / "product.img", corners, final, source_sha=receipt["product_sha256"],
                       overlay_sha=DIGEST(corners), target=Path("overlay") / CORNERS,
                       core_bytes=receipt["erofs_core_bytes"])
    result = json.loads((final / "product-receipt.json").read_bytes())
    updated = final / "product.img"
    block, size = IMAGE["BLOCK"], IMAGE["IMAGE_BYTES"]
    if args.live_trial is not None:
        verify_trial_delta(installed, updated)
    with installed.open("rb") as before, updated.open("rb") as after:
        changed = [index for index in range(size // block) if before.read(block) != after.read(block)]

    guards = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
    release = PROJECT / "boot-log-diagnostic"
    mounts = runpy.run_path(str(release / "package-rc9-native-lru-product.py"))["MOUNTS"]
    packages = runpy.run_path(str(release / "package-rc9-launcher-unirender.py"))
    companions, physical = (GEOMETRY[name] for name in ("COMPANIONS", "PHYSICAL"))

    def validate_delta(ranges, _positions, actual_block):
        actual = [index for start, end in ranges for index in range(start, end)]
        if actual_block != block or actual != changed:
            raise ValueError("Sparse replay differs from the two audited resource overlays")

    def guard(before, after):
        return guards["PROFILE"]["guard"](before, after, size, companions, partition="product",
                                          mount_pattern=mounts, description="RC9 panel decorations",
                                          physical_companions=physical)

    label = "display-corners-density-product" if args.live_trial is not None else LABEL
    packages["build_pair"](args.updater, installed, updated, final, partition="product", label=label,
                           expected_hashes=(DIGEST(installed), result["product_sha256"]), image_bytes=size,
                           mount_pattern=mounts, validate_delta=validate_delta, guard_factory=guard,
                           companion_hashes=companions, include_preflight=True, reproducible=True)


def verify_trial_delta(installed, updated):
    helpers = runpy.run_path(str(PROJECT / "integration-build/build-monster-manifest-root.py"))
    mounted, inventory, snapshot = (helpers[name] for name in ("mounted", "inventory", "snapshot"))
    changed_path = Path("overlay") / CORNERS
    with tempfile.TemporaryDirectory(prefix="rc9-display-compare-") as folder:
        scratch = Path(folder)
        with mounted(installed, scratch / "before") as before, mounted(updated, scratch / "after") as after:
            old, new = inventory(before), inventory(after)
            if old.keys() != new.keys():
                raise ValueError("The density correction changed the Product file inventory")
            content_changes = set()
            for name, path in old.items():
                previous, candidate = snapshot(path), snapshot(new[name])
                if name == changed_path:
                    previous, candidate = (record[:3] + record[4:] for record in (previous, candidate))
                if previous != candidate:
                    raise ValueError(f"Unexpected Product metadata change for {name}")
                if path.is_file() and not path.is_symlink() and DIGEST(path) != DIGEST(new[name]):
                    content_changes.add(name)
            if content_changes != {changed_path}:
                raise ValueError(f"Unexpected Product file changes {content_changes!r}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(dest="action", required=True)
    for action, fields, handler in (("overlay", ("framework", "oplus", "output"), build_overlays),
                                    ("package", ("source", "updater", "output"), package)):
        mode = actions.add_parser(action)
        mode.set_defaults(handler=handler)
        for field in fields:
            mode.add_argument(f"--{field}", required=True, type=Path)
        if action == "package":
            mode.add_argument("--live-trial", type=Path)
    args = parser.parse_args()
    args.handler(args)
