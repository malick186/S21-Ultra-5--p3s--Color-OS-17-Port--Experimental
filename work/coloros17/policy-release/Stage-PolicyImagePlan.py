#!/usr/bin/env python3
"""Stage vendor 30.0 mappings and matching init policy-selection digests."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import xml.etree.ElementTree as ET


def digest(data):
    return hashlib.sha256(data).hexdigest()


def stage(project, original_product_stamp):
    probe = project / "validation/platform-probe"
    selection = project / "policy-release/selection"
    selection.mkdir(parents=True, exist_ok=True)
    base = project / "policy-release"
    plan = {"system": {"files": []}, "system_ext": {"files": []}}
    receipts = {}

    for partition, assembly_root, platform in (
        ("system", "system/", "plat"),
        ("system_ext", "", "system_ext"),
    ):
        policy = probe / f"cil/{partition}/{platform}_sepolicy.cil"
        mapping = probe / f"prior-verified/{partition}/30.0.cil"
        stamp_name = f"{platform}_sepolicy_and_mapping.sha256"
        stamp = selection / stamp_name
        stamp.write_text(digest(policy.read_bytes() + mapping.read_bytes()) + "\n", encoding="ascii")
        local_files = plan[partition]["files"]
        label_root = f"{assembly_root}etc/selinux/"
        local_files.append({
            "target": label_root + stamp_name, "replace": True,
            "source": stamp.relative_to(project).as_posix(), "sha256": digest(stamp.read_bytes()),
        })
        for name in ("30.0.cil", "30.0.compat.cil"):
            source = probe / f"prior-verified/{partition}/{name}"
            local_files.append({
                "target": label_root + f"mapping/{name}", "replace": False,
                "metadata": label_root + "mapping/31.0.cil",
                "source": source.relative_to(project).as_posix(), "sha256": digest(source.read_bytes()),
            })
        receipts[partition] = {
            "selection_stamp": stamp_name,
            "policy_sha256": digest(policy.read_bytes()),
            "mapping_sha256": digest(mapping.read_bytes()),
            "selection_digest": stamp.read_text().strip(),
        }

    stamp = original_product_stamp.read_bytes()
    if not re.fullmatch(rb"[a-f0-9]{64}\r?\n?", stamp):
        raise ValueError("Expected the exact donor product policy-selection digest")
    (selection / "product_sepolicy_and_mapping.sha256").write_bytes(stamp)
    product_cil = (probe / "cil/product/product_sepolicy.cil").read_bytes()
    receipts["product"] = {
        "selection_stamp": "product_sepolicy_and_mapping.sha256",
        "policy_sha256": digest(product_cil),
        "selection_digest": stamp.decode("ascii").strip(),
        "source": "Unmodified verified ColorOS product EROFS",
    }

    matrix = ET.parse(project / "donor-vintf-eu203/system-vintf/compatibility_matrix.device.xml")
    section = matrix.find("sepolicy")
    if section is None or any(node.text == "30.0" for node in section.findall("sepolicy-version")):
        raise ValueError("Unexpected verified donor SELinux matrix")
    ET.SubElement(section, "sepolicy-version").text = "30.0"
    ET.indent(matrix, space="    ")
    new_matrix = base / "compatibility_matrix.device.xml"
    matrix.write(new_matrix, encoding="utf-8", xml_declaration=True)
    plan["system"]["files"].append({
        "target": "system/etc/vintf/compatibility_matrix.device.xml", "replace": True,
        "source": new_matrix.relative_to(project).as_posix(), "sha256": digest(new_matrix.read_bytes()),
    })
    (base / "policy-fixture-plan.json").write_text(json.dumps(plan, indent=2) + "\n", encoding="utf-8")
    (selection / "selection-receipt.json").write_text(json.dumps(receipts, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("original_product_stamp", type=Path)
    args = parser.parse_args()
    stage(args.project, args.original_product_stamp)


if __name__ == "__main__":
    main()
