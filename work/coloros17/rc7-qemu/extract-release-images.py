#!/usr/bin/env python3
"""Stage verified raw partition images from the owner-signed RC7 release for QEMU."""

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import subprocess
from zipfile import ZipFile


RC7_SHA256 = "e513e0991f0a74a1a2562a23ff46949c7beb68e65f07ba28adb098e63b5967db"
PARTITIONS = ("system_ext", "my_manifest", "my_engineering", "my_carrier",
              "my_heytap", "my_bigball", "my_region", "my_product", "my_stock")


def sha256(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def extract(archive, destination, expected):
    if sha256(archive) != RC7_SHA256:
        raise ValueError("Expected the exact previously verified RC7 owner-signed archive")
    destination.mkdir(parents=True, exist_ok=True)
    with ZipFile(archive) as release:
        for name in PARTITIONS:
            data = expected[name]
            target = destination / f"{name}.img"
            partial = destination / f"{name}.partial"
            blocks, tail = divmod(data["bytes"], 4096)
            if tail or release.read(f"{name}.patch.dat") or release.read(f"{name}.transfer.list").splitlines() != [
                    b"4", str(blocks).encode(), b"0", b"0", f"new 2,0,{blocks}".encode()]:
                raise ValueError(f"Unexpected full-image transfer layout for {name}")
            if not target.exists():
                with release.open(f"{name}.new.dat.br") as compressed, partial.open("xb") as writer:
                    with subprocess.Popen(["brotli", "-d", "-c"], stdin=subprocess.PIPE, stdout=writer) as decoder:
                        with decoder.stdin:
                            shutil.copyfileobj(compressed, decoder.stdin, length=8 * 1024 * 1024)
                        if decoder.wait():
                            raise ValueError(f"Brotli decode failed for {name}")
                if partial.stat().st_size != data["bytes"] or sha256(partial) != data["sha256"]:
                    raise ValueError(f"Decoded bytes differ from the verified image for {name}")
                partial.rename(target)
            elif target.stat().st_size != data["bytes"] or sha256(target) != data["sha256"]:
                raise ValueError(f"Existing raw partition differs from the verified image for {name}")
            print(f"{name} {data['bytes']} {data['sha256']}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for argument in ("archive", "receipt", "destination"):
        parser.add_argument(argument, type=Path)
    args = parser.parse_args()
    extract(args.archive, args.destination, json.loads(args.receipt.read_bytes())["partitions"])
