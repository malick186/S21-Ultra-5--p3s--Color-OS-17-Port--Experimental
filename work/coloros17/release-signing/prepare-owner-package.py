#!/usr/bin/env python3
"""Bind the exact staged owner components to the unlocked recovery installer."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
from zipfile import ZipFile


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def sha(data):
    return hashlib.sha256(data).hexdigest()


def public_key(header, blob):
    start = header.SIZE + header.authentication_data_block_size + header.public_key_offset
    return blob[start:start + header.public_key_size]


def check_bootstrap(plan_path, project, tool_path):
    plan = read_json(plan_path)
    signing = project / "release-signing"
    bootstrap_dir = signing / "owner-recovery-bootstrap"
    receipt = read_json(bootstrap_dir / "bootstrap-receipt.json")
    bootstrap = {}
    for name, size_key, hash_key in (
        ("recovery", "recovery_partition_bytes", "recovery_sha256"),
        ("vbmeta", "root_vbmeta_bytes", "root_vbmeta_sha256"),
    ):
        data = (bootstrap_dir / f"{name}.img").read_bytes()
        if (len(data), sha(data)) != (receipt[size_key], receipt[hash_key]):
            raise ValueError(f"Exact owner bootstrap {name} is different from its signed receipt")
        bootstrap[name] = {"bytes": len(data), "sha256": sha(data)}
    if not receipt["aosp_recovery_signature_and_hash_verified"] or not receipt["unchanged_recovery_prefix"]:
        raise ValueError("The owner recovery AVB or exact boot layout check failed")
    if "expected_bootstrap" in plan and plan["expected_bootstrap"] != bootstrap:
        raise ValueError("The package is bound to a different recovery bootstrap")
    mod = runpy.run_path(str(tool_path))
    avb = mod["Avb"]()
    require_signed = runpy.run_path(str(project / "overlay-build" / "prove-avb-chain.py"))["require_signed"]
    parsed = {}
    for name in ("vbmeta", "vbmeta_system", "dtbo"):
        record = plan["physical_inputs"][name]
        path = Path(record["path"])
        data = path.read_bytes()
        if (len(data), sha(data)) != (record["bytes"], record["sha256"]):
            raise ValueError(f"The signed physical {name} differs from the source plan")
        header, descriptors, blob, _ = require_signed(mod, avb, path)
        parsed[name] = ({row.partition_name: row for row in descriptors if hasattr(row, "partition_name")},
                        public_key(header, blob))
    top, top_key = parsed["vbmeta"]
    child, child_key = parsed["vbmeta_system"]
    if (sha(top_key), sha(child_key), parsed["dtbo"][1]) != (
        plan["top_public_key_sha256"], plan["child_public_key_sha256"], child_key,
    ) or receipt["root_public_key_sha256"] != sha(top_key):
        raise ValueError("The signed AVB signing identities are different from plan")
    for name, slot in (("recovery", 6), ("dtbo", 7), ("vbmeta_system", 2)):
        if top[name].public_key != child_key or top[name].rollback_index_location != slot:
            raise ValueError(f"The {name} key or rollback location is different from the candidate")
    if sha(top["recovery"].encode()) != receipt["replacement_recovery_chain_descriptor_sha256"]:
        raise ValueError("The ROM root must preserve the signed owner recovery chain byte for byte")
    if set(child) != set(plan["dynamic_inputs"]):
        raise ValueError("The logical AVB child has a different partition set")
    for name, pieces in plan["dynamic_inputs"].items():
        descriptor = child[name]
        if not isinstance(descriptor, mod["AvbHashtreeDescriptor"]) or (
            descriptor.tree_offset + descriptor.tree_size > sum(piece["bytes"] for piece in pieces)
        ):
            raise ValueError(f"The signed hashtree does not fit the actual bytes of {name}")
    full_boot = plan.get("physical_boot_footers", {})
    if set(full_boot) != {"boot", "vendor_boot"}:
        raise ValueError("Both physical boot images must fully replace their original Samsung tails")
    footers = runpy.run_path(str(signing / "sign-owner-boot-footers.py"))
    for name, evidence in full_boot.items():
        record = plan["physical_inputs"][name]
        data = Path(record["path"]).read_bytes()
        footer, _, key, descriptors = footers["read_footer"](data, mod)
        source = evidence["original_fixture"]
        if ((len(data), sha(data)) != (record["bytes"], record["sha256"]) or len(data) != 67108864
                or footer.original_image_size != top[name].image_size or key != top_key
                or source["sha256"] != sha(data[:footer.original_image_size])
                or sha(top[name].encode()) != evidence["root_hash_descriptor_sha256"]
                or evidence["physical_image"] != record or not evidence["aosp_owner_signature_and_hash_verified"]
                or [item.encode() for item in descriptors] != [top[name].encode()]):
            raise ValueError(f"Full-size {name} does not match the exact owner root and tested prefix")
    for name in ("boot", "vendor_boot", "dtbo"):
        descriptor = top[name] if name != "dtbo" else parsed["dtbo"][0][name]
        digest = hashlib.new(descriptor.hash_algorithm, descriptor.salt)
        with Path(plan["physical_inputs"][name]["path"]).open("rb") as stream:
            for _ in range(descriptor.image_size // 4096):
                digest.update(stream.read(4096))
            digest.update(stream.read(descriptor.image_size % 4096))
        if digest.digest() != descriptor.digest:
            raise ValueError(f"The signed {name} data hash differs from the packaged image")
    if "expected_bootstrap" not in plan:
        plan["expected_bootstrap"] = bootstrap
        plan_path.write_text(json.dumps(plan, indent=2) + "\n")
    return plan, bootstrap


def prepare(project, plan_path, tool_path, cert, prior, output):
    signing = project / "release-signing"
    system = project / "runtime-fix" / "owner-system"
    compiler = project / "policy-release" / "compiler" / "strict-precise-v4"
    recovery = signing / "owner-recovery"
    plan, bootstrap = check_bootstrap(plan_path, project, tool_path)
    packager = runpy.run_path(str(signing / "build-signed-package.py"))
    device = read_json(project / "policy-release" / "current-device.json")
    if (device["model"], device["vendor_device"], device["bootloader"], device["verified_boot_state"],
        device["vbmeta_device_state"], device["flash_locked"]) != (
        "SM-G998B", "p3s", "G998BXXSJHZC2", "orange", "unlocked", "0",
    ):
        raise ValueError("The last measured stock bootloader state is different from the owner build lane")
    signer = sha(packager["SIGNING"]["cert_der"](cert))
    ring = read_json(recovery / "owner-recovery-readback.json")
    smoke = read_json(recovery / "owner-recovery-smoke.json")
    if (ring["certificate_sha256"]["p3s-owner.x509.pem"] != signer or smoke["certificate_sha256"] != signer
            or not smoke["owner_certificate_from_recovery_ring_verified"]
            or not smoke["openssl_detached_cms_verified"]):
        raise ValueError("The signed recovery and OTA package do not share the verified owner certificate")
    reference = runpy.run_path(str(project / "overlay-build" / "inspect-p3s-boot-reference.py"))
    recovery_parser = runpy.run_path(str(signing / "inspect-recovery-trust.py"))
    _, _, ramdisk = recovery_parser["section"]((recovery / "owner-recovery.raw.img").read_bytes(), reference)
    entries = {name: value for name, _, value in reference["entries"](ramdisk)}
    bin_paths = ("sbin", "system/bin", "system/xbin", "bin")
    missing = {name for name in ("sh", "readlink", "cat", "dd", "sha256sum", "sync")
               if not any(f"{folder}/{name}" in entries for folder in bin_paths)}
    if missing:
        raise ValueError(f"The exact saved recovery RAM disk omits installer utilities {sorted(missing)}")
    with ZipFile(prior) as original:
        updater = original.read(packager["UPDATE_PATH"] + "update-binary")
    if sha(updater) != packager["UPDATER_SHA256"] or not all(
        op in updater for op in (b"run_program", b"map_partition", b"block_image_update", b"update_dynamic_partitions")
    ):
        raise ValueError("The pinned prior updater does not provide each required Edify operation")
    subprocess.run(["sh", "-n"], input=packager["device_check"](plan), text=True, check=True)
    policy = read_json(system / "installed-policy-selection.json")
    if (compiler / "strict.exit").read_text().strip() != "0" or not (
        policy["revision"] == "v4" and policy["three_selection_stamps_match"]
    ):
        raise ValueError("The exact enforcing V4 policy was not independently verified")
    if (system / "assembled-vintf.log.exit").read_text().strip() != "0" or (
        system / "assembled-vintf.log"
    ).read_text().splitlines()[-1] != "COMPATIBLE":
        raise ValueError("Official VINTF compatibility did not pass for this exact assembled candidate")
    apex = read_json(project / "runtime-fix" / "owner-apex" / "signed-readback.json")
    system_plan = read_json(system / "plan.json")
    image_sha = (system / "system.image-sha256.txt").read_text().split()[0]
    if (image_sha != plan["dynamic_inputs"]["system"][0]["sha256"]
            or system_plan["system"]["files"][0]["sha256"] != apex["container_sha256"]
            or not all(apex[key] for key in ("avb_hashtree_verified", "apk_signature_v3_verified", "manifests_unchanged"))):
        raise ValueError("The exact system image is not the separately verified owner runtime APEX build")
    proof = {
        "model": device["model"],
        "samsung_build": device["bootloader"],
        "verified_boot_state": device["verified_boot_state"],
        "deployment_lane": "owner-unlocked",
        "scope": "Host package admission and measured stock unlock state. Live recovery and ROM boot are separate.",
        "package_source_plan_sha256": sha(plan_path.read_bytes()),
        "approved_vbmeta_key_sha256": plan["top_public_key_sha256"],
        "approved_recovery_certificate_sha256": signer,
        "expected_bootstrap": bootstrap,
        "strict_enforcing_candidate_policy_verified": True,
        "exact_candidate_vintf_verified": True,
        "local_owner_recovery_bootstrap_verified": True,
        "local_owner_recovery_certificate_verified": True,
        "candidate_runtime_apex_host_verified": True,
    }
    output.write_text(json.dumps(proof, indent=2) + "\n")
    packager["gate_recovery"](plan_path, plan, output, cert)
    print(f"Package plan pinned at {proof['package_source_plan_sha256']}.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("project", "plan", "avbtool", "owner_certificate", "prior_package", "output"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    prepare(args.project, args.plan, args.avbtool, args.owner_certificate, args.prior_package, args.output)


if __name__ == "__main__":
    main()
