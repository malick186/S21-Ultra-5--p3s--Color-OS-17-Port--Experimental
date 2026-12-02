#!/usr/bin/env python3
"""Bind a revised enforcing boot image to the C2 delivery layout proven on the device."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
from zipfile import ZipFile


CONTROL = {
    "boot": "31c2b8537e171376c6b1b176ab25720e02a9acca929d067697db398059d533f9",
    "vendor_boot": "556f453c44e8b9982a1765e22221efdcdb75af5a8a0725750d315d0e74a9ac37",
    "dtbo": "76c6f8d13fc143636fad880ac6de7c3ebc1f37c7fe20e999539cfa40f286e35e",
    "vbmeta_system": "5be409f10bace1c3bf68410ae48f9fa3f978750640a44f204d4817c687e7338f",
    "vbmeta": "f111567249c567e73230fedbfc768c3b8398568de9efbb027f72d39b98ac619e",
}


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def stage(project, reference, boot_directory, avbtool, historical_key, output, kernel_source=None):
    signing = project / "release-signing"
    helpers = runpy.run_path(str(signing / "build-recovery-bootstrap.py"))
    footers = runpy.run_path(str(signing / "sign-owner-boot-footers.py"))
    module = runpy.run_path(str(avbtool))
    avb = module["Avb"]()
    sizes = load(signing / "trust-evidence.json")["selected_partition_bytes"]
    control_images = {}
    with ZipFile(reference) as archive:
        for name, expected in CONTROL.items():
            data = archive.read(f"{name}.img")
            if len(data) != sizes[name] or sha(data) != expected:
                raise ValueError(f"Historical boot control does not match device readback: {name}")
            control_images[name] = data
    old_footer, old_header, control_public, descriptors = footers["read_footer"](control_images["boot"], module)
    signer = module["RSAPublicKey"](str(historical_key)).encode()
    if signer != control_public:
        raise ValueError("The local compatibility key differs from the booted control's embedded AVB key")
    control_hash, = descriptors
    footers["check_image"](control_images["boot"], "boot", module, old_header, signer, control_hash)

    raw_boot = (boot_directory / "boot.raw.img").read_bytes()
    ramdisk = load(boot_directory / "generic-boot-readback.json")
    if sha(raw_boot) != ramdisk["raw_boot_sha256"] or len(raw_boot) != ramdisk["raw_boot_bytes"]:
        raise ValueError("The new boot ramdisk does not match its audited prefix")
    enforcement = load(project / "policy-release" / "assembled-component-plan.json")["selinux"]
    if (not enforcement["kernel_forces_enforcing"] or enforcement["permissive_domains"]
            or enforcement["strict_compiler_exit"]):
        raise ValueError("The port has no strict enforcing policy and compiled kernel receipt")
    image_size = int.from_bytes(raw_boot[8:12], "little")
    kernel_sha = sha(raw_boot[4096:4096 + image_size])
    candidate_kernel = kernel_source or project / "policy-release" / "kernel-with-symbols" / "Image"
    if kernel_sha != ramdisk["kernel_sha256"] or kernel_sha != sha(candidate_kernel.read_bytes()):
        raise ValueError("Boot does not contain the pinned enforcing kernel Image")
    new_hash = module["AvbHashDescriptor"](control_hash.encode())
    new_hash.image_size = len(raw_boot)
    new_hash.digest = hashlib.new(new_hash.hash_algorithm, new_hash.salt + raw_boot).digest()
    footer_blob = helpers["sign_metadata"](avb, old_header, [new_hash], historical_key)
    if len(footer_blob) != old_footer.vbmeta_size:
        raise ValueError("The regenerated metadata has a different footer format than the booted control")
    full_boot = helpers["put_footer"](module, raw_boot, footer_blob, sizes["boot"])
    footer = footers["check_image"](full_boot, "boot", module, old_header, signer, new_hash)
    control_images["boot"] = full_boot

    output.mkdir()
    physical = {}
    for name, data in control_images.items():
        path = output / f"{name}.img"
        with path.open("xb") as stream:
            stream.write(data)
        physical[name] = {"path": str(path.resolve()), "bytes": len(data), "sha256": sha(data)}
    verified = subprocess.run(
        ["python3", str(avbtool), "verify_image", "--image", physical["boot"]["path"],
         "--key", str(historical_key)], capture_output=True, text=True, check=True,
    )
    if "Successfully verified sha256 hash" not in verified.stdout:
        raise ValueError("AOSP verification did not check the compatibility boot payload")

    audit = load(project / "first-boot-audit" / "booted-control-container-delta.json")
    bootstrap = load(signing / "owner-recovery-bootstrap" / "bootstrap-receipt.json")
    expected = {
        name: {"bytes": sizes[name], "sha256": audit["partitions"][name]["stock_c2"]["partition_sha256"]}
        for name in ("boot", "vendor_boot", "dtbo")
    }
    expected["recovery"] = {"bytes": bootstrap["recovery_partition_bytes"], "sha256": bootstrap["recovery_sha256"]}
    expected["vbmeta"] = {"bytes": bootstrap["root_vbmeta_bytes"], "sha256": bootstrap["root_vbmeta_sha256"]}
    plan = {
        "model": "SM-G998B",
        "samsung_build": "G998BXXSJHZC2",
        "avb_flags": 2,
        "dynamic_inputs": load(signing / "owner-rom-avb" / "package-source-plan.json")["dynamic_inputs"],
        "physical_inputs": physical,
        "expected_bootstrap": expected,
    }
    (output / "package-source-plan.json").write_text(json.dumps(plan, indent=2) + "\n")
    report = {
        "physical_images": physical,
        "prior_booted_partition_hashes": CONTROL,
        "historical_embedded_boot_key_sha256": sha(signer),
        "aosp_footer_and_boot_hash_verified": True,
        "previous_footer_raw_size": old_footer.original_image_size,
        "candidate_footer_raw_size": footer.original_image_size,
        "avb_top_flags": 2,
        "ramdisk": ramdisk,
        "strict_enforcing_policy": enforcement,
        "bootloader_acceptance_of_rc2_verified": False,
    }
    (output / "boot-delivery-readback.json").write_text(json.dumps(report, indent=2) + "\n")
    print(physical["boot"]["sha256"])


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("project", "reference", "boot_directory", "avbtool", "historical_key", "output"):
        parser.add_argument(arg, type=Path)
    parser.add_argument("--kernel-source", type=Path, help="Exact independently audited replacement Image")
    args = parser.parse_args()
    stage(args.project, args.reference, args.boot_directory, args.avbtool, args.historical_key, args.output,
          args.kernel_source)
