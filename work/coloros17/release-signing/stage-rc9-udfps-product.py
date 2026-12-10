#!/usr/bin/env python3
"""Stage verified fingerprint geometry and owner-sign its exact RC9 Product delta."""

import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
LABEL = "udfps-geometry-product"
SOURCE = "e5e31bc8453603c0c5eff58c31098914df7b7def5f197954017abc294d16942f"
CORE_BYTES = 163_577_856
SIGNER = "98755f2119b12e745b9971a60dbd81ed34b22b145650cb428881b51400ee7d57"
APK = "P3SUdfpsGeometryOverlay.apk"
TARGET = Path("overlay") / APK
COMPANIONS = {
    "system": "a27bfae250540e8dd41db6baf8fa730b3dacb890ede8b9d61c889614f5ade8f1",
    "system_ext": "6077fa858094704a251822ce96ea0a4b77c5ba9e53de619934970970cd97b45f",
    "odm": "dc30d4ab1e3030d0c3dd026cdec34b031577bd67e8e8d0b17781a38aac5ae54c",
    "vendor": "17f87867e6106f43493901d502d86567587513027e1127e33acbb98a86f61255",
    "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
}


def verify_idmap(apk, framework, output, qemu, linker, libraries, idmap):
    prefix = (qemu, "-E", f"LD_LIBRARY_PATH={libraries}", linker, idmap)
    artifact = output / "geometry.idmap"
    flags = ("--target-apk-path", framework, "--overlay-apk-path", apk)
    subprocess.run([*prefix, "create", *flags, "--idmap-path", artifact,
                    "--policy", "public", "--policy", "product"], check=True)
    result = subprocess.check_output([*prefix, "dump", "--idmap-path", artifact], text=True)
    mapping = result.partition("Mapping:\n")[2].strip()
    if mapping != ("0x010700fb -> 0x7f010000 "
                   "(array/config_udfps_sensor_props -> array/config_udfps_sensor_props)"):
        raise ValueError(f"The native idmap does not map exactly one expected resource: {mapping!r}")
    public = subprocess.run([*prefix, "create", *flags, "--idmap-path", output / "public-only.idmap",
                             "--policy", "public"], capture_output=True, text=True)
    if public.returncode == 0 or "no resources were overlaid" not in public.stderr + public.stdout:
        raise ValueError("Expected the enforced public-only negative control to reject the overlay")
    (output / "native-idmap-proof.txt").write_text(
        result + "Public-only control rejected: no resources were overlaid.\n", encoding="utf-8")


def build(source, overlay, framework, aapt2, apksigner, qemu, linker, libraries, idmap, updater, output):
    common = runpy.run_path(str(HERE / "stage-rc9-battery-health-product.py"))
    rro = runpy.run_path(str(HERE / "stage-rc9-udfps-geometry-rro.py"))
    a2dp = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
    mounts = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-native-lru-product.py"))["MOUNTS"]
    packages = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    size, block, digest = (common[name] for name in ("IMAGE_BYTES", "BLOCK", "digest"))

    if output.exists() or output.is_symlink():
        raise FileExistsError("Choose a new Product geometry staging directory")
    if digest(framework) != rro["FRAMEWORK_SHA256"]:
        raise ValueError("The idmap verification target does not match the RC9 framework")
    rro["check_apk"](aapt2, overlay)
    signature = subprocess.check_output([apksigner, "verify", "--verbose", "--print-certs", overlay], text=True)
    signers = re.findall(r"^Signer #\d+ certificate SHA-256 digest: (\w+)$", signature, re.M)
    if signers != [SIGNER] or "Verified using v3 scheme (APK Signature Scheme v3): true" not in signature:
        raise ValueError("Expected the verified package owner signature")
    output.mkdir(parents=True)
    verify_idmap(overlay, framework, output, qemu, linker, libraries, idmap)
    common["stage"](source, overlay, output, source_sha=SOURCE, overlay_sha=digest(overlay),
                    target=TARGET, core_bytes=CORE_BYTES)
    receipt_path = output / "product-receipt.json"
    receipt = json.loads(receipt_path.read_bytes())
    receipt.update({"native_idmap_enforcing_verified": True, "native_idmap_public_only_rejected": True,
                    "geometry_pixels_at_1440x3200": rro["GEOMETRY"], "apk_signer_sha256": SIGNER,
                    "handset_execution_verified": False})
    receipt_path.write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")

    def validate_delta(ranges, _positions, actual_block):
        actual = [index for start, end in ranges for index in range(start, end)]
        if actual_block != block or actual != receipt["changed_blocks"]:
            raise ValueError("Product sparse transfer differs from the audited filesystem candidate")

    def guard(before, after):
        return a2dp["PROFILE"]["guard"](before, after, size, COMPANIONS, partition="product",
                                       mount_pattern=mounts, description="RC9 fingerprint geometry",
                                       physical_companions=a2dp["CAMERA"]["PHYSICAL_COMPANIONS"])

    packages["build_pair"](updater, source, output / "product.img", output, partition="product", label=LABEL,
                           expected_hashes=(SOURCE, receipt["product_sha256"]), image_bytes=size,
                           mount_pattern=mounts, validate_delta=validate_delta, guard_factory=guard,
                           companion_hashes=COMPANIONS, include_preflight=True, reproducible=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("source", "overlay", "framework", "aapt2", "apksigner", "qemu", "linker", "libraries", "idmap",
                  "updater", "output"):
        parser.add_argument(f"--{field}", required=True, type=Path)
    build(**vars(parser.parse_args()))
