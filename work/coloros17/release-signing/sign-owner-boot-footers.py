#!/usr/bin/env python3
"""Complete PIT-sized owner boot images while preserving the signed AVB root."""

import argparse
import hashlib
import json
from pathlib import Path
import runpy
import subprocess
import tarfile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read_footer(data, module):
    footer_type = module["AvbFooter"]
    footer = footer_type(data[-footer_type.SIZE:])
    blob = data[footer.vbmeta_offset:footer.vbmeta_offset + footer.vbmeta_size]
    header_type = module["AvbVBMetaHeader"]
    header = header_type(blob[:header_type.SIZE])
    start = header.SIZE + header.authentication_data_block_size
    key = blob[start + header.public_key_offset:start + header.public_key_offset + header.public_key_size]
    desc_start = start + header.descriptors_offset
    descriptors = module["parse_descriptors"](blob[desc_start:desc_start + header.descriptors_size])
    if header.flags or not module["verify_vbmeta_signature"](header, blob):
        raise ValueError("A physical boot image has invalid embedded signed AVB metadata")
    return footer, header, key, descriptors


def check_image(data, name, module, embed_header, expected_key, expected_hash):
    footer, header, actual_key, descriptors = read_footer(data, module)
    item, = descriptors
    fields = ("algorithm_type", "flags", "rollback_index", "rollback_index_location",
              "required_libavb_version_major", "required_libavb_version_minor")
    if (actual_key != expected_key or not isinstance(item, module["AvbHashDescriptor"])
            or item.partition_name != name or item.encode() != expected_hash.encode()
            or any(getattr(embed_header, field) != getattr(header, field) for field in fields)):
        raise ValueError(f"The signed {name} footer differs from the exact expected metadata")
    if footer.original_image_size != item.image_size or footer.vbmeta_offset < item.image_size:
        raise ValueError(f"The signed {name} footer uses incorrect image geometry")
    if hashlib.new(item.hash_algorithm, item.salt + data[:item.image_size]).digest() != item.digest:
        raise ValueError(f"The full-size {name} image differs from the embedded signed prefix")
    return footer


def stage(project, plan_path, avbtool, key):
    signing = project / "release-signing"
    plan = json.loads(plan_path.read_text())
    if plan.get("physical_boot_footers"):
        raise ValueError("The staged plan already includes final physical boot footers")
    module = runpy.run_path(str(avbtool))
    avb = module["Avb"]()
    proof = runpy.run_path(str(project / "overlay-build" / "prove-avb-chain.py"))
    recovery = runpy.run_path(str(signing / "build-recovery-bootstrap.py"))
    helpers = runpy.run_path(str(signing / "inspect-trust.py"))
    official = json.loads((signing / "trust-evidence.json").read_text())
    limits = official["selected_partition_bytes"]
    key_bytes = module["RSAPublicKey"](str(key)).encode()
    top_record = plan["physical_inputs"]["vbmeta"]
    top = Path(top_record["path"])
    header, top_descriptors, blob, _ = proof["require_signed"](module, avb, top)
    if (recovery["public_from_header"](header, blob) != key_bytes
            or sha(key_bytes) != plan["top_public_key_sha256"] or sha(top.read_bytes()) != top_record["sha256"]):
        raise ValueError("The existing signed ROM root differs from the staged owner identity")
    stock_ap, = (project / "firmware" / "stock" / "verified").glob("AP_G998BXXSJHZC2*.tar.md5")
    updated = {}
    with tarfile.open(stock_ap, mode="r:") as archive:
        for name in ("boot", "vendor_boot"):
            record = plan["physical_inputs"][name]
            data = Path(record["path"]).read_bytes()
            if (len(data), sha(data)) != (record["bytes"], record["sha256"]):
                raise ValueError(f"The exact staged raw {name} fixture changed")
            stock = recovery["read_ap"](archive, name, helpers["tool"])
            if len(stock) != limits[name]:
                raise ValueError(f"Stock {name} footer has inconsistent physical size")
            stock_footer, old_header, stock_key, original = read_footer(stock, module)
            if sha(stock_key) != official["stock_c2"]["vbmeta"]["embedded_public_key_sha256"]:
                raise ValueError(f"Stock {name} footer is signed by a different OEM key")
            old_hash, = original
            check_image(stock, name, module, old_header, stock_key, old_hash)
            new_hash, = (row for row in top_descriptors if isinstance(row, module["AvbHashDescriptor"])
                         and row.partition_name == name)
            if new_hash.image_size != len(data) or new_hash.flags != old_hash.flags:
                raise ValueError(f"Signed root {name} geometry does not match its raw prefix")
            embedded = recovery["sign_metadata"](avb, old_header, [new_hash], key)
            full = recovery["put_footer"](module, data, embedded, limits[name])
            new_footer = check_image(full, name, module, old_header, key_bytes, new_hash)
            if full[:len(data)] != data or len(full) != len(stock):
                raise ValueError(f"The full {name} image did not preserve its actual header and payload")
            output = plan_path.parent / f"{name}.img"
            with output.open("xb") as stream:
                stream.write(full)
            checked = subprocess.run(["python3", str(avbtool), "verify_image", "--image", str(output),
                                      "--key", str(key)], capture_output=True, check=True)
            if b"Successfully verified sha256 hash" not in checked.stdout:
                raise ValueError(f"Independent AOSP verification omitted the {name} payload")
            final = {"path": str(output.resolve()), "bytes": len(full), "sha256": sha(full)}
            updated[name] = {"original_fixture": record, "physical_image": final,
                             "stock_footer_original_bytes": stock_footer.original_image_size,
                             "owner_footer_original_bytes": new_footer.original_image_size,
                             "root_hash_descriptor_sha256": sha(new_hash.encode()),
                             "aosp_owner_signature_and_hash_verified": True}
            plan["physical_inputs"][name] = final
            print(f"{name}: {len(data)} original bytes and a matching owner footer in {len(full)} bytes.", flush=True)
    plan["physical_boot_footers"] = updated
    temp = plan_path.with_name("package-source-plan.final.tmp")
    temp.write_text(json.dumps(plan, indent=2) + "\n")
    temp.replace(plan_path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("project", "plan", "avbtool", "owner_avb_key"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    stage(args.project, args.plan, args.avbtool, args.owner_avb_key)


if __name__ == "__main__":
    main()
