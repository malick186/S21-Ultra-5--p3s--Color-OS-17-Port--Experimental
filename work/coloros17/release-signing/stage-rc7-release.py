#!/usr/bin/env python3
"""Derive RC7 from its exact RC6 baseline and checked replacement images."""

import argparse
from hashlib import sha256
import json
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile
from zipfile import BadZipFile, ZipFile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
RC6 = runpy.run_path(str(HERE / "stage-rc6-release.py"))
RC5 = runpy.run_path(str(HERE / "stage-rc5-release.py"))
R4 = RC6["R4"]
BUILD = RC6["BUILD"]
SCOPE = "owner-unlocked-legacy-c2-rc7"
NAME = RC6["NAME"].replace("-RC6-", "-RC7-")
PROOF = RC6["PROOF_NAME"].replace("-RC6-", "-RC7-")
SOURCE_SHA = "25c9d24143e4e1f769893925c4058a7adb8659f86bdfd0cfe0af9660e3146bbc"
SOURCE_SIZE = 8_011_866_932
LOGICAL = {"system", "vendor"}
PHYSICAL = {"boot"}
MANIFEST, UPDATER, HELPER = (RC6[name] for name in ("MANIFEST", "UPDATER", "HELPER"))
INSTALL_MARKER = b"P3S_OWNER_ROM_RC7_INSTALL_COMPLETE"
PREFLIGHT = "p3s-rc7-owner-signed-preflight.zip"
INIT_SHA = "bd08d667dc396a533c9558238f9583dfc61115ff29f6395a6f12634cd14d5cee"
ORIGINAL_INIT_SHA = "61ac86a67ff6c008aa3cd72dacf1042b73caeb80a98067be05b5893c8ff75abc"
ORIGINAL_DEFAULT_PROP_SHA = "484775b06638bd7050c73aa3daf58e1ec0f114ab471dca95861f8db5488d9f01"
DEFAULT_PROP_SHA = "ec9f1266683cff61ce8315b05cc3e29ba3e962c907c8dd43d664aab95bb67eb4"
DUMP_EROFS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin/dump.erofs")


def digest(data):
    return sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_bytes())


def read_delivery(path, source):
    delivery = load(path)
    parts = delivery["partitions"]
    if not isinstance(parts, dict) or set(parts) != LOGICAL | PHYSICAL:
        raise ValueError("RC7 requires the exact BOOT, System init, and Vendor zygote replacements")
    logical = {}
    physical = {}
    for name, item in parts.items():
        expected = source["partitions"][name]
        if (item["image_bytes"] != expected["bytes"] or not RC6["hex_sha"](item["image_sha256"])
                or item["image_sha256"] == expected["sha256"]):
            raise ValueError(f"The new {name} must change contents while preserving exact RC6 geometry")
        image = RC6["artifact_path"](path, item["image_path"], item["image_bytes"])
        if name in PHYSICAL:
            physical[name] = image.read_bytes()
            if digest(physical[name]) != item["image_sha256"]:
                raise ValueError(f"The delivered {name} changed")
            continue
        if not all(RC6["hex_sha"](item[key]) for key in ("data_sha256", "transfer_list_sha256")):
            raise ValueError(f"The new {name} lacks exact compression evidence")
        data = RC6["artifact_path"](path, item["data_path"], item["data_bytes"])
        logical[name] = {**item, "image_path": image, "data_path": data}

    evidence = {key: (path.parent / value).resolve(strict=True)
                for key, value in delivery.get("evidence", {}).items()}
    if not (LOGICAL | {"init_guest"}) <= evidence.keys() or "policy" in evidence:
        raise ValueError("RC7 requires System, Vendor and exact init guest proofs with the existing enforcing policy")
    boot_proof = (path.parent / delivery["boot_proof"]).resolve(strict=True)
    return physical, {"partitions": logical}, boot_proof, evidence


def verify_boot(image, baseline, proof, containers, avb):
    expected = {"candidate_boot_sha256": digest(image), "candidate_boot_bytes": len(image),
                "source_rc6_boot_sha256": RC6["BOOT_SHA"], "kernel_forces_selinux_enforcing": True,
                "aosp_avb_signature_and_hash_verified": True, "intended_fatal_init_reboot_target": "recovery"}
    if (any(proof.get(key) != value for key, value in expected.items())
            or proof.get("kernel_forces_selinux_enforcing") is not True
            or proof.get("aosp_avb_signature_and_hash_verified") is not True):
        raise ValueError("The supplied enforcing BOOT proof does not match the exact delivery")
    old_kernel, old_ramdisk, old_offset = RC5["boot_parts"](baseline)
    kernel, ramdisk, offset = RC5["boot_parts"](image)
    old, new = [containers["read_container"](item, avb, "boot") for item in (baseline, image)]
    footer = new["footer"]
    fields = ("key_sha256", "algorithm_type", "flags", "rollback_index", "required_libavb")
    geometry = ("original_image_bytes", "signed_hash_bytes", "embedded_vbmeta_offset", "embedded_vbmeta_bytes")
    command = baseline[44:1580].partition(b"\0")[0]
    addition = b" androidboot.init_fatal_reboot_target=recovery"
    start = 44 + len(command)
    end = start + len(addition)
    raw_size = old["footer"]["original_image_bytes"]
    if (not command or any(baseline[start:end + 1]) or end >= 1580
            or image[:raw_size] != baseline[:start] + addition + baseline[end:raw_size]
            or proof.get("candidate_cmdline") != (command + addition).decode("ascii")
            or proof.get("changed_payload_byte_range") != {"start": start, "end_exclusive": end}
            or kernel != old_kernel or digest(kernel) != RC6["KERNEL_SHA"] or offset != old_offset
            or not ramdisk or ramdisk != old_ramdisk
            or not new["authenticated_signature_verified"] or not footer["signed_raw_hash_verified"]
            or any(old[key] != new[key] for key in fields)
            or any(old["footer"][key] != footer[key] for key in geometry)
            or footer["signed_hash_bytes"] != footer["original_image_bytes"]
            or footer["raw_to_avb_nonzero_bytes"] or footer["avb_to_footer_nonzero_bytes"]
            or offset + len(ramdisk) > footer["original_image_bytes"]):
        raise ValueError("The new BOOT failed exact enforcing-kernel, Android geometry or authenticated AVB validation")
    return {"sha256": digest(image), "bytes": len(image), "kernel_sha256": digest(kernel),
            "kernel_forces_selinux_enforcing": True, "ksu_susfs_enabled": False,
            "ramdisk_sha256": digest(ramdisk), "ramdisk_offset": offset,
            "init_fatal_reboot_target": "recovery", "avb": new}


def verify_logical(logical, source, evidence):
    parts = logical["partitions"]
    proofs = {name: load(evidence[name]) for name in LOGICAL}
    delivery_fields = ("image_bytes", "image_sha256", "data_bytes", "data_sha256", "transfer_list_sha256")
    for name, proof in proofs.items():
        if (proof["partition"] != name or proof["source_rc6_partition_sha256"] != source["partitions"][name]["sha256"]
                or any(proof[key] != parts[name][key] for key in delivery_fields)
                or not all(proof.get(gate) is True for gate in ("exact_brotli_readback", "local_hashtree_verified"))):
            raise ValueError(f"The matching independently staged {name} proof is required")

    system = proofs["system"]
    tree = system["full_tree_readback"]
    init = subprocess.check_output([str(DUMP_EROFS), "--cat", "--path=/system/bin/init",
                                    str(parts["system"]["image_path"])])
    if (system["filesystem"] != "erofs" or system["filesystem_bytes"] != 801_275_904
            or system["init_path"] != "/system/bin/init" or system["init_original_sha256"] != ORIGINAL_INIT_SHA
            or system["init_patched_sha256"] != INIT_SHA or system["init_byte_offsets_changed"] != [1_179_333]
            or len(init) != 2_921_104 or digest(init) != INIT_SHA
            or not all(system.get(gate) is True for gate in ("bytes_outside_one_init_cluster_identical", "erofs_fsck_passed"))
            or tree["entries_verified"] != 3434 or tree["unchanged_donor_entries"] != 3433
            or tree["planned_changes_verified"] != ["system/bin/init"]):
        raise ValueError("The delivered System does not carry the exact metadata-preserving init microfix")

    guest = load(evidence["init_guest"])
    if (guest["kernel_sha256"] != RC6["KERNEL_SHA"] or guest["corrected_init_sha256"] != INIT_SHA
            or guest["unmodified_fatal_restart_command"] != "reboot_target=recovery"
            or guest["corrected_fatal_restart_command"] != "recovery"
            or not all(guest.get(gate) is True for gate in (
                "selinux_enforcing_reported_by_corrected_guest", "v4_property_init_aborted",
                "v5_property_init_passed", "v5_parsed_vendor_default_prop"))):
        raise ValueError("The exact enforcing guest result did not substantiate the delivered init fix")

    vendor = proofs["vendor"]
    update = vendor["file_update"]
    vendor_path = str(parts["vendor"]["image_path"])

    def read_vendor(path):
        return subprocess.check_output(["debugfs", "-R", f"cat {path}", vendor_path], stderr=subprocess.PIPE)

    properties = read_vendor("/default.prop")
    files = source["embedded_policy_file_sha256_verified_from_images"]
    vendor_policy = files["vendor"]["/etc/selinux/plat_pub_versioned.cil"]
    if (vendor["filesystem"] != "ext4" or vendor.get("ext4_check_passed") is not True
            or len(vendor["changed_ext4_blocks"]) != 1 or update["path"] != "/default.prop"
            or update["from"] != "zygote64_32" or update["to"] != "zygote64"
            or update["before_sha256"] != ORIGINAL_DEFAULT_PROP_SHA or update.get("inode_metadata_and_label_preserved") is not True
            or properties.count(b"\nro.zygote=zygote64   \n") != 1
            or digest(properties.replace(b"\nro.zygote=zygote64   \n", b"\nro.zygote=zygote64_32\n")) != ORIGINAL_DEFAULT_PROP_SHA
            or digest(properties) != DEFAULT_PROP_SHA or update["after_sha256"] != DEFAULT_PROP_SHA
            or vendor["v5_vendor_policy_bridge_sha256"] != vendor_policy
            or digest(read_vendor("/etc/selinux/plat_pub_versioned.cil")) != vendor_policy):
        raise ValueError("The delivered Vendor does not carry the exact zygote64 and enforcing policy readbacks")
    return source["rc6_policy_sha256"], files


def prepare(archive, source, physical, logical):
    manifest = archive.read(MANIFEST)
    script = archive.read(UPDATER)
    parts = dict(source["partitions"])
    if (json.loads(manifest) != {"scope": RC6["SCOPE"], "partitions": parts}
            or digest(archive.read(HELPER)) != R4["EXPECTED_HELPER"] or len(archive.infolist()) != 54
            or b"format(" in script or "recovery.img" in archive.namelist()
            or INSTALL_MARKER in script or script.count(b"assert(block_image_update(") != 13
            or script.count(b'") == "0" || abort("Partition readback failed");') != 18):
        raise ValueError("The exact RC6 installer structure or stock guard is absent")

    for name in physical.keys() | logical["partitions"].keys():
        old = parts[name]
        blocks = BUILD["image_blocks"](old["bytes"])
        if name in physical:
            new = digest(physical[name])
            target = f'"/dev/block/by-name/{name}"'
        else:
            item = logical["partitions"][name]
            new = item["image_sha256"]
            target = f'map_partition("{name}")'
            transfers = archive.read(f"{name}.transfer.list")
            if (transfers != BUILD["transfer"](item["image_bytes"]).encode()
                    or digest(transfers) != item["transfer_list_sha256"]
                    or archive.getinfo(f"{name}.patch.dat").file_size != 0):
                raise ValueError(f"The new {name} does not preserve the exact RC6 block transfer")
        condition = f'{target}, "{blocks}", "{old["sha256"]}"'.encode()
        if script.count(condition) != 1 or manifest.count(old["sha256"].encode()) != 1:
            raise ValueError(f"A unique RC6 installer readback is required for {name}")
        script = script.replace(condition, f'{target}, "{blocks}", "{new}"'.encode())
        manifest = manifest.replace(old["sha256"].encode(), new.encode())
        parts[name] = {**old, "sha256": new}
    manifest = manifest.replace(RC6["SCOPE"].encode(), SCOPE.encode())
    if json.loads(manifest) != {"scope": SCOPE, "partitions": parts}:
        raise ValueError("The new manifest does not match the measured replacement bytes")
    completion = b'ui_print("' + INSTALL_MARKER + b'");\n'
    return {MANIFEST: manifest, UPDATER: script + completion,
            **{f"{name}.img": data for name, data in physical.items()}}, parts


def verify_source(path, receipt, proof, certificate):
    if (path.name != RC6["NAME"] or path.stat().st_size != SOURCE_SIZE
            or proof.get("archive_sha256") != SOURCE_SHA or proof.get("archive_bytes") != SOURCE_SIZE
            or proof.get("archive") != path.name or proof.get("payload_partitions") != 18
            or proof.get("official_openssl_detached_cms_verified_with_exact_owner_certificate") is not True
            or proof.get("owner_certificate_sha256_der") != R4["CERT_SHA"]
            or digest(R4["SIGN"]["cert_der"](certificate)) != R4["CERT_SHA"]
            or receipt.get("vbmeta_flags") != 2 or proof.get("avb_flags") != 2
            or receipt.get("all_payloads_verified_in_zip") is not True
            or receipt.get("liblp_exact_layout_readback") is not True
            or receipt.get("recovery_installer_included") is not True or receipt.get("model") != "SM-G998B"
            or receipt["partitions"]["boot"]["sha256"] != RC6["BOOT_SHA"]
            or receipt["signer"]["certificate_sha256"] != R4["CERT_SHA"]
            or any(item["scope"] != RC6["SCOPE"] or item["installer_revision"] != 7
                   or item["rc6_policy_sha256"] != RC6["POLICY_SHA"]
                   or item["unchanged_preflight_helper_sha256"] != R4["EXPECTED_HELPER"]
                   for item in (receipt, proof))):
        raise ValueError("Expected the exact published, owner-signed RC6 distribution and sidecars")


def derive(source, delivery_path, output_dir, owner_key, cert, avb_path):
    output_dir = output_dir.resolve(strict=True)
    names = (NAME, NAME + ".receipt.json", PROOF, PREFLIGHT, PREFLIGHT + ".receipt.json")
    if any((output_dir / name).exists() or (output_dir / name).is_symlink() for name in names):
        raise FileExistsError("The destination RC7 release paths must be unused")
    receipt = load(source.with_suffix(".zip.receipt.json"))
    verify_source(source, receipt, load(source.with_name(RC6["PROOF_NAME"])), cert)
    physical, logical, boot_proof, evidence = read_delivery(delivery_path, receipt)
    policy, policy_files = verify_logical(logical, receipt, evidence)
    if subprocess.check_output(["openssl", "pkey", "-in", str(owner_key), "-pubout"]) != subprocess.check_output(
            ["openssl", "x509", "-in", str(cert), "-pubkey", "-noout"]):
        raise ValueError("The signing key does not match the pinned owner certificate")

    compare = runpy.run_path(str(PROJECT / "first-boot-audit" / "Compare-BootContainers.py"))
    avb = runpy.run_path(str(avb_path))
    with ZipFile(source) as original:
        layout, ranges, zip64 = RC6["stored_layout"](original)
        boot = verify_boot(physical["boot"], original.read("boot.img"), load(boot_proof), compare, avb)
        small, partitions = prepare(original, receipt, physical, logical)
        compressed = {f"{p}.new.dat.br": item for p, item in logical["partitions"].items()}
        growth = sum(item["data_bytes"] - original.getinfo(name).file_size for name, item in compressed.items())
        if shutil.disk_usage(output_dir).free < SOURCE_SIZE + growth + (32 << 20):
            raise ValueError("The output volume has insufficient space for one streamed RC7 ZIP")
        expected_changes = {**{name: digest(value) for name, value in small.items()},
                            **{name: item["data_sha256"] for name, item in compressed.items()}}
        print("Verifying the immutable RC6 signature and its ZIP member contents.", flush=True)
        source_hashes = RC6["StoredDigests"](ranges)
        if R4["VERIFY"](source, cert, signed_chunk_observer=source_hashes.observe)["archive_sha256"] != SOURCE_SHA:
            raise ValueError("The exact RC6 archive failed independent owner verification")
        before = source_hashes.finish(receipt["signer"]["signed_bytes"])

        with tempfile.TemporaryDirectory(prefix="rc7-staging-", dir=output_dir) as directory:
            stage = Path(directory)
            target, target_receipt, target_proof, smoke, smoke_receipt = (stage / name for name in names)
            print("Streaming RC7 with the verified replacement contents.", flush=True)
            RC6["rebuild"](original, target, zip64, small, logical)
            with ZipFile(target) as staged:
                new_layout, after_ranges, after_zip64 = RC6["stored_layout"](staged)
                if list(new_layout) != list(layout) or new_layout != layout or after_zip64 != zip64:
                    raise ValueError("The staged RC7 ZIP changed the verified RC6 storage layout")
                RC6["read_back_delivery"](staged, logical)

            common = {name: receipt[name] for name in ("model", "recovery_installer_included",
                      "liblp_exact_layout_readback", "vbmeta_flags", "preflight_boot_guard")}
            common.update({"scope": SCOPE, "installer_revision": 8, "source_rc6_archive_sha256": SOURCE_SHA,
                           "rc7_boot_delivery": {"boot": boot}, "rc7_policy_sha256": policy,
                           "rc7_init_parser_sha256": INIT_SHA, "rc7_vendor_zygote": "zygote64",
                           "rc7_vendor_default_prop_sha256": DEFAULT_PROP_SHA,
                           "boot_proof_sha256": digest(boot_proof.read_bytes()),
                           "delivery_receipt_sha256": digest(delivery_path.read_bytes()),
                           "evidence_sha256": {name: digest(path.read_bytes()) for name, path in evidence.items()},
                           "embedded_policy_file_sha256_verified_from_images": policy_files,
                           "partition_deliveries": {name: {key: item[key] for key in (
                               "image_bytes", "image_sha256", "data_bytes", "data_sha256", "transfer_list_sha256")}
                               for name, item in logical["partitions"].items()},
                           "property_area_initialized_in_enforcing_host_test": True,
                           "unchanged_preflight_helper_sha256": R4["EXPECTED_HELPER"],
                           "changed_zip_members": sorted(expected_changes),
                           "unchanged_zip_member_payloads": {name: value for name, value in before.items()
                                                            if name not in expected_changes},
                           "live_boot_and_selinux_verified": False})
            print("Signing RC7 and independently verifying all stored member bytes.", flush=True)
            signer = R4["SIGN"]["sign_zip"](target, owner_key, cert)
            RC6["write_json"](target_receipt, {**common, "partitions": partitions, "signer": signer,
                                             "all_payloads_verified_in_zip": True})
            output_hashes = RC6["StoredDigests"](after_ranges)
            independent = R4["VERIFY"](target, cert, signed_chunk_observer=output_hashes.observe)
            after = output_hashes.finish(signer["signed_bytes"])
            if (after != {**before, **expected_changes}
                    or {name for name, value in before.items() if after[name] != value} != expected_changes.keys()):
                raise ValueError("The output changes differ from the measured RC7 manifest")
            preflight = runpy.run_path(str(HERE / "Prepare-ROMPreflightZip.py"))["build"]
            preflight(target, smoke, owner_key, cert)
            preflight_digest = digest(smoke.read_bytes())
            RC6["write_json"](target_proof, {**independent, **common, "preflight_sha256": preflight_digest})
            for path in (target, smoke, smoke_receipt):
                with path.open("r+b") as stream:
                    os.fsync(stream.fileno())
            RC6["publish"]([(path, output_dir / path.name) for path in
                            (target_receipt, target_proof, smoke_receipt, smoke, target)])
    print(f"{independent['archive_sha256']}  {output_dir / NAME}", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source-zip", "delivery-receipt", "output-dir"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    parser.add_argument("--avbtool", type=Path, default=PROJECT / "donor-research" / "aosp-avbtool-native.py")
    parser.add_argument("--owner-key", type=Path, default=PROJECT / "owner-signing" / "package.pem")
    parser.add_argument("--owner-certificate", type=Path, default=PROJECT / "owner-signing" / "package.x509.pem")
    args = parser.parse_args()
    try:
        derive(args.source_zip, args.delivery_receipt, args.output_dir,
               args.owner_key, args.owner_certificate, args.avbtool)
    except (OSError, ValueError, KeyError, TypeError, struct.error, BadZipFile, subprocess.CalledProcessError) as error:
        parser.exit(1, f"Cannot derive RC7: {error}\n")


if __name__ == "__main__":
    main()
