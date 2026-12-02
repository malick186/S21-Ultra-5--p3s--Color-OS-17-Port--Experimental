#!/usr/bin/env python3
"""Compare the exact Samsung C2 and earlier p3s DTBO table payloads."""

import argparse
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import tarfile
from zipfile import ZipFile


def sha(data):
    return hashlib.sha256(data).hexdigest()


def table(image):
    magic, total, header, entry, count, offset, page, version = struct.unpack_from(">8I", image)
    if (magic != 0xD7B7AB1E or total > len(image) or entry < 32 or offset < header
            or offset + count * entry > total):
        raise ValueError("Invalid Android DTBO table")
    rows = []
    blobs = []
    for index in range(count):
        size, start, ident, revision, *custom = struct.unpack_from(">8I", image, offset + index * entry)
        if start + size > total:
            raise ValueError("DTBO payload exceeds the declared table")
        blob = image[start:start + size]
        blobs.append(blob)
        rows.append({"id": ident, "revision": revision, "custom": custom, "bytes": size,
                     "sha256": sha(blob)})
    return {"raw_bytes": len(image), "raw_sha256": sha(image), "table_data_bytes": total,
            "table_data_sha256": sha(image[:total]), "version": version,
            "table_page_bytes": page, "entries": rows}, blobs


def properties(blob, offsets=False):
    magic, total, body, strings, _, _, _, _, string_bytes, body_bytes = struct.unpack_from(">10I", blob)
    if magic != 0xd00dfeed or total > len(blob) or body + body_bytes > total or strings + string_bytes > total:
        raise ValueError("Unsupported or truncated flat device tree")
    tree = {}
    stack = []
    cursor = body
    while cursor < body + body_bytes:
        tag, = struct.unpack_from(">I", blob, cursor)
        cursor += 4
        if tag == 1:
            end = blob.index(0, cursor, body + body_bytes)
            stack.append(blob[cursor:end].decode())
            cursor = (end + 4) & ~3
        elif tag == 2:
            stack.pop()
        elif tag == 3:
            length, offset = struct.unpack_from(">II", blob, cursor)
            cursor += 8
            name_end = blob.index(0, strings + offset, strings + string_bytes)
            name = blob[strings + offset:name_end].decode()
            value = blob[cursor:cursor + length]
            tree[("/".join(stack) or "/", name)] = (cursor, value) if offsets else value
            cursor = (cursor + length + 3) & ~3
        elif tag == 4:
            continue
        elif tag == 9:
            return tree
        else:
            raise ValueError("Unrecognized flat device tree token")
    raise ValueError("Flat device tree end token is missing")


def property_deltas(stock, prior):
    original = properties(stock)
    modified = properties(prior)
    changes = []
    for path, name in sorted(original.keys() | modified.keys()):
        before = original.get((path, name))
        after = modified.get((path, name))
        if before == after:
            continue
        row = {"node": path, "property": name,
               "status": "added" if before is None else "removed" if after is None else "changed"}
        for stage, value in (("before", before), ("after", after)):
            if value is not None:
                row[stage] = {"bytes": len(value), "sha256": sha(value)}
                if value.endswith(b"\0") and all(byte == 0 or 32 <= byte < 127 for byte in value):
                    row[stage]["strings"] = value.rstrip(b"\0").decode().split("\0")
                elif len(value) <= 16:
                    row[stage]["hex"] = value.hex()
        changes.append(row)
    return changes


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("stock_ap", type=Path)
    parser.add_argument("prior_zip", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    with tarfile.open(args.stock_ap, mode="r:") as archive:
        with archive.extractfile("dtbo.img.lz4") as entry:
            c2, c2_blobs = table(subprocess.run(["lz4", "-dc"], input=entry.read(),
                                                capture_output=True, check=True).stdout)
    with ZipFile(args.prior_zip) as archive:
        prior, prior_blobs = table(archive.read("dtbo.img"))
    result = {"stock_c2": c2, "prior_p3s": prior,
              "table_payloads_identical": c2["table_data_sha256"] == prior["table_data_sha256"],
              "individual_overlay_payloads_identical": c2["entries"] == prior["entries"],
              "semantic_property_deltas": [property_deltas(first, second)
                                           for first, second in zip(c2_blobs, prior_blobs, strict=True)]}
    args.output.write_text(json.dumps(result, indent=2) + "\n")
    print({key: value for key, value in result.items() if key.endswith("_identical")})


if __name__ == "__main__":
    main()
