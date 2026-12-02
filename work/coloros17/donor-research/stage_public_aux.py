"""Stage and verify selected auxiliary images from the pinned EU ColorOS OTA."""

import argparse
import json
import os
import subprocess
import sys
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from urllib.parse import urlsplit

from oplus_tool import payload

from stage_public_core import STEP, stage_ranges, verified_image


SMALL = ("my_engineering", "my_heytap", "my_carrier", "my_region", "my_bigball", "my_manifest")
LARGE = ("my_product", "my_stock")
VERIFICATION = ("vbmeta", "vbmeta_system", "vbmeta_vendor")
SOURCE_DIRECTORY = Path(__file__).resolve().parent
DONOR_DIRECTORY = SOURCE_DIRECTORY.parent / "firmware" / "donor-eu203"


def stage_image(info, partition, record, images, inputs):
    name = partition.name
    destination = images / f"{name}.img"
    if verified_image(destination, record):
        print(f"{name}: keeping existing verified image", flush=True)
        return record

    staged = inputs / f"{name}.payload.bin"
    if not staged.is_file():
        temporary = staged.with_suffix(".part")
        next_report = STEP

        def progress(done, total, _):
            nonlocal next_report
            if done >= next_report or done == total:
                print(f"{name}: {done:,}/{total:,} compressed bytes staged", flush=True)
                next_report = done + STEP

        stage_ranges(info, partition, temporary, progress)
        temporary.replace(staged)

    decoder = SOURCE_DIRECTORY / "ssut-2.1.0-windows" / "payload-dumper-go.exe"
    scratch = images / f"decode-{name}-{os.getpid()}"
    scratch.mkdir()
    subprocess.run([str(decoder), "-q", "-c", "2", "-p", name, "-o", str(scratch), str(staged)], check=True)
    candidate = scratch / f"{name}.img"
    if not verified_image(candidate, record):
        raise ValueError("The decoded image does not match the pinned size and SHA-256")
    if destination.exists():
        raise FileExistsError("An unexpected destination already exists")
    candidate.replace(destination)
    scratch.rmdir()
    print(f"{name}: image verified against the OTA manifest SHA-256", flush=True)
    return record


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("partitions", nargs="+", choices=(*SMALL, *LARGE, "small", "large", "verification"))
    args = parser.parse_args()
    groups = {"small": SMALL, "large": LARGE, "verification": VERIFICATION}
    names = tuple(dict.fromkeys(name for argument in args.partitions for name in groups.get(argument, (argument,))))

    source = json.loads((SOURCE_DIRECTORY / "resolved-eu-donor.local.json").read_text(encoding="utf-8"))
    pinned = json.loads((SOURCE_DIRECTORY / "eu-donor-range-manifest.json").read_text(encoding="utf-8"))
    origin = urlsplit(source["url"])
    if (origin.scheme, origin.hostname, source["version"], source["md5"]) != (
        "https", pinned["cdn"], pinned["version"], pinned["archive_md5_published"]
    ) or pinned["uses_source_operations"]:
        raise ValueError("Unexpected firmware archive identity")

    info = payload.inspect(source["url"])
    if info.is_delta or info.compressed:
        raise ValueError("The refreshed OTA cannot supply the selected full image operations")
    records = {record["name"]: record for record in pinned["partitions"] if record["name"] in names}
    partitions = {partition.name: partition for partition in info.partitions if partition.name in names}
    if set(records) != set(partitions) or set(records) != set(names):
        raise ValueError("The OTA is missing a pinned auxiliary partition")

    for name in names:
        expected = records[name]
        actual = partitions[name]
        if (actual.size, actual.sha256, actual.download_size) != (
            expected["image_bytes"], expected["sha256"], expected["payload_data_bytes"]
        ) or expected["source_needed"]:
            raise ValueError("The refreshed partition metadata differs from the pinned manifest")

    is_verification = "verification" in args.partitions
    if is_verification and set(names) != set(VERIFICATION):
        parser.error("verification must be staged separately from auxiliary filesystems")
    folder = DONOR_DIRECTORY / "verification-images" if is_verification else DONOR_DIRECTORY
    images = folder if is_verification else folder / "aux-images"
    inputs = folder / "subset-payloads"
    images.mkdir(exist_ok=True)
    inputs.mkdir(exist_ok=True)
    print(f"Confirmed {pinned['version']} and {len(names)} pinned auxiliary partition digests", flush=True)
    errors = []
    with ThreadPoolExecutor(max_workers=2) as pool:
        tasks = {pool.submit(stage_image, info, partitions[name], records[name], images, inputs): name for name in names}
        for future in as_completed(tasks):
            name = tasks[future]
            try:
                future.result()
            except Exception as error:
                print(f"{name}: staging stopped ({type(error).__name__})", flush=True)
                errors.append(name)

    report_set = VERIFICATION if is_verification else (*SMALL, *LARGE)
    verified = [
        record for record in pinned["partitions"]
        if record["name"] in report_set
        and verified_image(images / f"{record['name']}.img", record)
    ]
    summary = folder / ("verified-images.json" if is_verification else "verified-aux-images.json")
    temporary = summary.with_suffix(f".{os.getpid()}.tmp")
    temporary.write_text(json.dumps({"version": pinned["version"], "images": verified}, indent=2) + "\n",
                         encoding="utf-8")
    temporary.replace(summary)
    return bool(errors)


if __name__ == "__main__":
    try:
        sys.exit(main())
    except Exception as error:
        # An HTTP exception can contain an unexpired signed firmware URL.
        print(f"Auxiliary image staging stopped ({type(error).__name__})", flush=True)
        sys.exit(1)
