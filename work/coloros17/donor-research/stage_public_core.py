"""Stage selected donor OTA operations with the tagged upstream Range client."""

import hashlib
import json
import struct
import sys
import threading
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlsplit

from oplus_tool import payload


CORE = ("product", "system", "system_ext")
STEP = 64 * 1024 * 1024
RANGE_CHUNK = 16 * 1024 * 1024


def verified_image(image, record):
    if not image.is_file() or image.stat().st_size != record["image_bytes"]:
        return False
    with image.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest() == record["sha256"]


def subset_layout(info, part):
    """Keep the upstream thin-payload layout while merging only adjacent reads."""
    ranges = []
    offset = 0
    fields = []
    for number, wire, entry in payload.fields(part.raw):
        if number == 8:
            operation = payload.fields(entry)
            length = payload.first(operation, 3, 0)
            source_offset = info.payload_offset + info.data_offset + payload.first(operation, 2, 0)
            operation = [(n, w, value) for n, w, value in operation if n != 2]
            operation.append((2, 0, offset))
            entry = payload.pack_fields(operation)
            if length:
                if ranges and ranges[-1][0] + ranges[-1][1] == source_offset:
                    previous_start, previous_length = ranges.pop()
                    ranges.append((previous_start, previous_length + length))
                else:
                    ranges.append((source_offset, length))
                offset += length
        fields.append((number, wire, entry))
    manifest = []
    for number, wire, entry in payload.fields(info.manifest):
        if number in (4, 5):
            continue
        if number == 13:
            name = payload.first(payload.fields(entry), 1, b"").decode()
            if name != part.name:
                continue
            entry = payload.pack_fields(fields)
        manifest.append((number, wire, entry))
    packed = payload.pack_fields(manifest)
    return b"CrAU" + struct.pack(">QQI", 2, len(packed), 0) + packed, ranges


def stage_ranges(info, part, temporary, report):
    header, ranges = subset_layout(info, part)
    total = part.download_size
    resumed = 0
    if temporary.is_file():
        with temporary.open("rb") as existing:
            previous_header = existing.read(len(header))
        previous_length = temporary.stat().st_size - len(header)
        if previous_header == header and 0 <= previous_length <= total:
            resumed = previous_length
        else:
            raise ValueError("Existing temporary payload has a different header")
    else:
        with temporary.open("wb") as new:
            new.write(header)
    if resumed:
        print(f"{part.name}: resuming from {resumed:,} previously staged bytes", flush=True)
    done = resumed
    with payload.open_source(info.source, threading.Event()) as reader, temporary.open("ab") as out:
        for start, length in ranges:
            skipped = min(length, resumed)
            resumed -= skipped
            length -= skipped
            start += skipped
            if length:
                reader.seek(start)
            while length:
                amount = min(length, RANGE_CHUNK)
                out.write(payload.read_exact(reader, amount))
                length -= amount
                done += amount
                report(done, total, "")
    if done != total:
        raise ValueError("Staged donor data length does not match the manifest")


def stage(info, part, record, root):
    image = root / "core-images" / (part.name + ".img")
    if verified_image(image, record):
        print(f"{part.name}: keeping existing manifest-verified image", flush=True)
        return
    pending = root / "subset-payloads"
    final = pending / (part.name + ".payload.bin")
    progress_at = STEP
    if final.is_file():
        print(f"{part.name}: keeping existing complete subset payload for verification", flush=True)
        return
    temporary = final.with_suffix(".part")

    def report(done, total, _):
        nonlocal progress_at
        if done >= progress_at or done == total:
            print(f"{part.name}: {done:,}/{total:,} compressed bytes staged", flush=True)
            progress_at = done + STEP

    print(f"{part.name}: starting selected-operation download ({part.download_size:,} compressed bytes)", flush=True)
    stage_ranges(info, part, temporary, report)
    temporary.replace(final)


def main():
    source = json.loads(Path("resolved-eu-donor.local.json").read_text(encoding="utf-8"))
    manifest = json.loads(Path("eu-donor-range-manifest.json").read_text(encoding="utf-8"))
    uri = urlsplit(source["url"])
    if (uri.scheme, uri.hostname, source["version"], source["md5"]) != (
        "https", manifest["cdn"], manifest["version"], manifest["archive_md5_published"]
    ) or manifest["uses_source_operations"]:
        raise ValueError("Unexpected donor identity")
    info = payload.inspect(source["url"])
    if info.is_delta or info.compressed:
        raise ValueError("Donor payload is unsuitable for selective remote staging")
    records = {row["name"]: row for row in manifest["partitions"] if row["name"] in CORE}
    selected = {part.name: part for part in info.partitions if part.name in CORE}
    if set(records) != set(CORE) or set(selected) != set(CORE):
        raise ValueError("Donor core partition set does not match")
    for name, part in selected.items():
        if (part.size, part.sha256, part.download_size) != (
            records[name]["image_bytes"], records[name]["sha256"], records[name]["payload_data_bytes"]
        ):
            raise ValueError("Refreshed donor partition metadata did not match")
    root = Path.cwd().parent / "firmware" / "donor-eu203"
    (root / "subset-payloads").mkdir(parents=True, exist_ok=True)
    (root / "core-images").mkdir(parents=True, exist_ok=True)
    errors = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = {pool.submit(stage, info, selected[name], records[name], root): name for name in CORE}
        for future in as_completed(tasks):
            try:
                future.result()
            except Exception as error:
                # Lower-level HTTP exceptions may contain the signed URL.
                name = tasks[future]
                print(f"{name}: extraction input staging failed ({type(error).__name__})", flush=True)
                errors.append(name)
    return bool(errors)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        print(f"Donor staging stopped ({type(error).__name__})", flush=True)
        sys.exit(1)
