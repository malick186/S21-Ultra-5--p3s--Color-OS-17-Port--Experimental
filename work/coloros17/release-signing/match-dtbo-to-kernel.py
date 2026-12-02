#!/usr/bin/env python3
"""Bind the tested p3s DTBO's Samsung debug address fields to a rebuilt Image."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import runpy
import struct
from zipfile import ZipFile


PARENT = "/fragment@sec_debug_data/__overlay__/sec_debug_data"
CHARGING_NODE = "/fragment@smd/__overlay__/samsung_mobile_device/pass-through"
FIELDS = {(PARENT + "/kallsyms", name): name for name in (
    "_einittext", "kallsyms_markers", "kallsyms_names", "kallsyms_num_syms", "kallsyms_offsets",
    "kallsyms_relative_base", "kallsyms_token_index", "kallsyms_token_table")}
FIELDS[(PARENT + "/kconstants", "swapper_pg_dir")] = "swapper_pg_dir"
CHARGING = ("fixed_sc_cap", "init_delay", "max_icl", "min_cap", "start_delay", "vfloat")
EXPECTED_PRIOR_DTBO = "76c6f8d13fc143636fad880ac6de7c3ebc1f37c7fe20e999539cfa40f286e35e"
EXPECTED_PRIOR_IMAGE = "fda0d228f943cb38aaba1c488338a8a82d21b60aea80232310663dd3a292f964"


def sha(data):
    return hashlib.sha256(data).hexdigest()


def boot_kernel(path):
    with path.open("rb") as file:
        head = file.read(4096)
        if head[:8] != b"ANDROID!" or struct.unpack_from("<I", head, 40)[0] != 3:
            raise ValueError("The intended boot image is not Android header v3")
        kernel_size = struct.unpack_from("<I", head, 8)[0]
        kernel = file.read(kernel_size)
        if not kernel or len(kernel) != kernel_size:
            raise ValueError("The intended boot image omitted its full kernel")
    return sha(kernel)


def symbol_map(path):
    addresses = {}
    for line in path.read_text().splitlines():
        columns = line.split()
        if len(columns) == 3 and columns[2] in FIELDS.values():
            address = int(columns[0], 16)
            if address >> 48 != 0xffff or columns[2] in addresses:
                raise ValueError(f"Ambiguous or invalid linked ARM64 address for {columns[2]}")
            addresses[columns[2]] = address.to_bytes(8, "big")
    if set(addresses) != set(FIELDS.values()):
        raise ValueError("The exact linked System.map lacks a required debug symbol")
    return addresses


def validate_local_schema(dts, values):
    text = dts.read_text()
    for name, value in values.items():
        pattern = r"(?m)^\s*" + re.escape(name) + r"\s*=\s*<([^<>]+)>\s*;"
        candidates = re.findall(pattern, text)
        if not any(b"".join(int(part, 0).to_bytes(4, "big") for part in item.split()) == value
                   for item in candidates):
            return False
    return True


def stage(args):
    helper = runpy.run_path(str(Path(__file__).resolve().with_name("compare-dtbo.py")))
    prop = helper["properties"]
    old_image = sha(args.prior_kernel_image.read_bytes())
    wanted_image = sha(args.rebuilt_kernel_image.read_bytes())
    if old_image != EXPECTED_PRIOR_IMAGE:
        raise ValueError("The original linked kernel does not match the prior RC1 kernel")
    if boot_kernel(args.exact_boot_image) != wanted_image:
        raise ValueError("The rebuilt linked Image differs from the actual new boot image")
    old_map = symbol_map(args.prior_system_map)
    new_map = symbol_map(args.rebuilt_system_map)
    with ZipFile(args.prior_zip) as archive:
        prior = archive.read("dtbo.img")
    if sha(prior) != EXPECTED_PRIOR_DTBO:
        raise ValueError("The original p3s DTBO differs from its previous on-device readback")
    table, blobs = helper["table"](prior)
    if len(blobs) != 8:
        raise ValueError("Expected exactly eight prior p3s DTBO entries")
    dts_files = sorted(args.p3s_dts_directory.glob("p3s_*.dts"))
    if not dts_files:
        raise ValueError("The exact p3s DTS source schema is unavailable")
    data_length = ((table["table_data_bytes"] + 4095) // 4096) * 4096
    if data_length >= len(prior) or any(prior[table["table_data_bytes"]:data_length]):
        raise ValueError("The original DTBO payload does not have known zero alignment padding")
    rewritten = bytearray(prior[:data_length])
    _, _, _, stride, _, list_start, _, _ = struct.unpack_from(">8I", prior)
    checked = []
    slices = []
    for index, blob in enumerate(blobs):
        records = prop(blob, offsets=True)
        schema_values = {name: records[key][1] for key, name in FIELDS.items()}
        for name in CHARGING:
            schema_values[name] = records[(CHARGING_NODE, name)][1]
        matching = [dts.name for dts in dts_files if validate_local_schema(dts, schema_values)]
        if not matching:
            raise ValueError(f"Prior entry {index} does not match the real local p3s DTS literals")
        _, payload_start = struct.unpack_from(">II", prior, list_start + index * stride)
        mismatches = []
        for key, symbol in FIELDS.items():
            relative, prior_field = records[key]
            if len(prior_field) != 8:
                raise ValueError(f"Unexpected prior DTBO field width for {symbol}")
            if old_map[symbol] != prior_field:
                mismatches.append(symbol)
            absolute = payload_start + relative
            rewritten[absolute:absolute + 8] = new_map[symbol]
            slices.append((absolute, prior_field))
        checked.append({"entry": index, "matching_source_dts_names": matching,
                        "prior_linked_kernel_pointer_mismatches": mismatches,
                        "fields_rewritten": list(FIELDS.values())})
    for index, blob in enumerate(helper["table"](rewritten)[1]):
        records = prop(blob)
        if any(records[key] != new_map[name] for key, name in FIELDS.items()):
            raise ValueError(f"The patched DTBO entry {index} failed linked-symbol readback")
    before = bytearray(rewritten)
    for offset, original in slices:
        before[offset:offset + len(original)] = original
    if before != prior[:data_length]:
        raise ValueError("A charging property or an unrelated DTBO byte changed")
    with args.output.open("xb") as artifact:
        artifact.write(rewritten)
    result = {"scope": "Unsigned host DTBO table. Enforcing boot and crash-debug runtime use remain untested.",
              "prior_dtbo_sha256": EXPECTED_PRIOR_DTBO, "prior_kernel_sha256": old_image,
              "linked_rebuilt_kernel_sha256": wanted_image,
              "paired_boot_sha256": sha(args.exact_boot_image.read_bytes()),
              "rebuilt_system_map_sha256": sha(args.rebuilt_system_map.read_bytes()),
              "candidate_dtbo_unsigned_sha256": sha(rewritten),
              "encoding": "Direct 8-byte big-endian linked symbol value. No offset inferred from previous images.",
              "other_table_bytes_preserved": True, "charging_properties_preserved": list(CHARGING),
              "entries": checked}
    args.receipt.write_text(json.dumps(result, indent=2) + "\n")
    print(f"Verified eight DTBO overlays and {len(slices)} linked-symbol fields.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("prior_zip", "prior_kernel_image", "prior_system_map", "p3s_dts_directory",
                  "rebuilt_kernel_image", "rebuilt_system_map", "exact_boot_image", "output", "receipt"):
        parser.add_argument(field, type=Path)
    stage(parser.parse_args())


if __name__ == "__main__":
    main()
