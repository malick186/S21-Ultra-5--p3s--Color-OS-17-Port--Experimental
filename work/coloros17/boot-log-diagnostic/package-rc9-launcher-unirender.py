#!/usr/bin/env python3
"""Owner-sign exact RC9 my_product installer and rollback for Launcher UniRender."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import runpy
from shutil import copyfileobj
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile, ZipInfo


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
SIGNING = PROJECT / "release-signing"
SYSTEM = "ac624e5278e1ed9b8bd8595d8c754c6216cb18669b7f3567aaa7fb9fccfb7986"
VENDOR = "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545"
HELPER = "p3s-rc9-launcher-unirender-check.sh"


def installer(action, partition="my_product", label="launcher-unirender", companions=("system", "vendor"),
              *, physical_vendor_boot=False):
    if physical_vendor_boot and partition != "vendor_boot":
        raise ValueError("The physical updater path is reserved for Vendor Boot")
    target = '"/dev/block/by-name/vendor_boot"' if physical_vendor_boot else f'map_partition("{partition}")'
    helper = f"p3s-rc9-{label}-check.sh"
    marker = label.replace("-", "_").upper()
    mappers = "".join(f', map_partition("{name}")' for name in companions)
    script = f'''getprop("ro.product.device") == "p3s" || abort("Unexpected device");
getprop("ro.boot.em.model") == "SM-G998B" || abort("Unexpected model");
getprop("ro.boot.bootloader") == "G998BXXSJHZC2" || abort("Unexpected bootloader");
getprop("ro.twrp.version") == "3.7.1_12-Chiclet_v2" || abort("Unexpected recovery");
assert(package_extract_file("{helper}", "/tmp/{helper}"));
run_program("/sbin/sh", "/tmp/{helper}", "check", {target}{mappers}) == "0" || abort("RC9 baseline mismatch or {partition} mounted");
'''
    if action != "preflight":
        script += f'''assert(block_image_update({target}, package_extract_file("{partition}.transfer.list"), "{partition}.new.dat.br", "{partition}.patch.dat"));
run_program("/sbin/sh", "/tmp/{helper}", "verify", {target}) == "0" || abort("RC9 {partition} readback failed");
'''
    return (script + f'ui_print("P3S_RC9_{marker}_{action.upper()}_VERIFIED");\n').encode()


def build_pair(updater_archive, original, image, output, *, partition, label, mount_pattern, expected_hashes,
               image_bytes, validate_delta, guard_factory=None, companion_hashes=None, include_preflight=False,
               full_rollback=False, reproducible=False, physical_vendor_boot=False):
    trace = runpy.run_path(str(HERE / "package-rc9-tee-trace.py"))
    webview = runpy.run_path(str(HERE / "package-rc9-webview-memfd.py"))
    sparse = runpy.run_path(str(SIGNING / "build-monster-root-transfer.py"))
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    cert, key = (PROJECT / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    if companion_hashes is None:
        companion_hashes = {"system": SYSTEM, "vendor": VENDOR}

    with ZipFile(updater_archive) as package:
        updater = package.read(support["UPDATER"])
    cert_sha = sha256(signing["cert_der"](cert)).hexdigest()
    if sha256(updater).hexdigest() != support["UPDATER_SHA"] or cert_sha != support["OWNER_CERT_SHA"]:
        raise ValueError("Expected the tested TWRP updater and the pinned owner certificate")

    helper_name = f"p3s-rc9-{label}-check.sh"
    profiles = {"install": (0, 1), "rollback": (1, 0)}
    if include_preflight:
        profiles = {"preflight": (0, 0), **profiles}
    names = {action: f"SM-G998B-RC9-{label}-{action}-owner-signed.zip" for action in profiles}
    paths = [part for name in names.values() for part in (name, name + ".receipt.json")]
    if not output.is_dir() or any((output / name).exists() or (output / name).is_symlink() for name in paths):
        raise FileExistsError("Use an existing staging directory with unused ZIP and receipt paths")

    with tempfile.TemporaryDirectory(prefix=f"rc9-{label}-zip-", dir=output) as folder:
        scratch = Path(folder)
        ranges, positions, hashes = sparse["compare"](original, image, scratch, image_bytes=image_bytes)
        if hashes != expected_hashes:
            raise ValueError("The source or candidate differs from its exact verified image")
        block = sparse["BLOCK"]
        validate_delta(ranges, positions, block)

        for action, (source_index, target_index) in profiles.items():
            before, after = hashes[source_index], hashes[target_index]
            if guard_factory is None:
                helper = webview["guard"](before, after, image_bytes, trace["RECOVERY"], trace["VENDOR_BOOT"],
                                          ((SYSTEM, VENDOR),), companion="system", mount_pattern=mount_pattern)
            else:
                helper = guard_factory(before, after)
            subprocess.run(["sh", "-n"], input=helper, check=True)
            name = names[action]
            package_path = scratch / name
            entries = {support["UPDATER"]: updater,
                       support["EDIFY"]: installer(action, partition, label, tuple(companion_hashes),
                                                  physical_vendor_boot=physical_vendor_boot),
                       support["CERTIFICATE"]: cert.read_bytes(), helper_name: helper}
            payload, blocks = None, 0
            transfer_ranges = []
            if action != "preflight":
                overwrite = action == "rollback" and full_rollback
                transfer_ranges = [[0, image_bytes // block]] if overwrite else ranges
                payload_source = original if overwrite else positions[target_index]
                transfer, payload, blocks = sparse["compressed_transfer"](transfer_ranges, payload_source, scratch)
                webview["verify_transfer"]((original, image)[source_index], payload, transfer, transfer_ranges, block, after)
                entries.update({f"{partition}.transfer.list": transfer.encode(), f"{partition}.patch.dat": b""})
            payload_member = f"{partition}.new.dat.br"
            with ZipFile(package_path, "x", compression=ZIP_STORED) as package:
                for entry, contents in entries.items():
                    package.writestr(fixed_entry(entry) if reproducible else entry, contents)
                if payload is not None:
                    if reproducible:
                        info = fixed_entry(payload_member)
                        info.file_size = payload.stat().st_size
                        with payload.open("rb") as source, package.open(info, "w") as destination:
                            copyfileobj(source, destination)
                    else:
                        package.write(payload, payload_member)
            signed = signing["sign_zip"](package_path, key, cert)
            archive_hash = support["verify_cms"](package_path, cert, signed, scratch)
            with ZipFile(package_path) as package:
                expected = set(entries) | ({payload_member} if payload is not None else set())
                if set(package.namelist()) != expected or any(
                        package.read(entry) != contents for entry, contents in entries.items()):
                    raise ValueError("The owner-signed ZIP failed content verification")
                if payload is not None:
                    with package.open(payload_member) as stream:
                        archived_hash = file_digest(stream, "sha256").hexdigest()
                    if archived_hash != sparse["hash_file"](payload):
                        raise ValueError("The owner-signed ZIP does not carry the verified transfer")
            record = {"archive_sha256": archive_hash, "bytes": package_path.stat().st_size, "blocks": blocks,
                      "only_write": partition if payload is not None else None,
                      f"source_{partition}_sha256": before, f"target_{partition}_sha256": after,
                      **{f"required_{name}_sha256": digest for name, digest in companion_hashes.items()},
                      "changed_ranges": transfer_ranges,
                      "owner_certificate_sha256": cert_sha, "owner_cms_verified": True,
                      "exact_sparse_apply_verified": payload is not None, "handset_execution_verified": False}
            (scratch / (name + ".receipt.json")).write_text(json.dumps(record, indent=2) + "\n")
            print(name, blocks, archive_hash, flush=True)
        for name in paths:
            (scratch / name).rename(output / name)


def fixed_entry(name):
    info = ZipInfo(name)
    info.create_system = 3
    info.external_attr = 0o100644 << 16
    return info


def build(updater_archive, original, staged, output):
    stage = runpy.run_path(str(SIGNING / "stage-rc9-launcher-unirender.py"))
    receipt = json.loads((staged / "my_product-receipt.json").read_bytes())
    image_bytes = stage["IMAGE_BYTES"]
    physical = stage["XML_EXTENT"][4] + stage["XML_ENABLE"]
    expected = {"model": "SM-G998B", "image_bytes": image_bytes, "source_sha256": stage["SOURCE_SHA"],
                "old_xml_sha256": stage["SOURCE_XML_SHA"], "changed_xml": stage["XML_PATH"], "xml_version": 20260608,
                "xml_image_byte_offset": physical, "core_bytes_changed": 1, "launcher_uni_render_enabled": False,
                "global_uni_render_enabled": True, "erofs_metadata_identical": True, "erofs_check_passed": True,
                "standalone_owner_avb_verified": True, "avb_child_public_key_sha256": stage["OWNER_CHILD_SHA"]}
    if any(receipt.get(field) != value for field, value in expected.items()):
        raise ValueError("Expected the verified my_product launcher correction receipt")

    def validate_delta(ranges, positions, block):
        indices = [index for start, end in ranges for index in range(start, end)]
        core = [index for index in indices if index * block < stage["CORE_BYTES"]]
        if indices != receipt["sparse_block_indices"] or core != [physical // block]:
            raise ValueError("The sparse transfer differs from the measured XML and integrity blocks")
        with positions[0].open("rb") as before, positions[1].open("rb") as after:
            baseline, candidate = before.read(block), after.read(block)
        local = physical % block
        if baseline[local:local + 1] != b"1" or candidate != baseline[:local] + b"0" + baseline[local + 1:]:
            raise ValueError("The my_product filesystem transfer changes more than the launcher switch")

    build_pair(updater_archive, original, staged / "my_product.img", output, partition="my_product",
               label="launcher-unirender", mount_pattern="my_product|tmp/my_product",
               expected_hashes=(expected["source_sha256"], receipt["my_product_sha256"]),
               image_bytes=image_bytes, validate_delta=validate_delta)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("updater-archive", "original", "staged", "output"):
        parser.add_argument(f"--{name}", type=Path, required=True)
    build(**vars(parser.parse_args()))
