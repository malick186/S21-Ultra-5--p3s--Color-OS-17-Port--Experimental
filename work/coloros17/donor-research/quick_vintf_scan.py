"""Inventory and selectively recover VINTF XML through hashed OTA ranges."""

import argparse
import json
import re
import stat
import subprocess
import tempfile
from pathlib import Path
from urllib.parse import urlsplit

from erofs_range_reader import ErofsFormatError, ErofsReader, SparseErofsExtractor
from oplus_tool import payload
from oplus_tool.network import RangeReader
from ota_partition_reader import OtaPartitionReader


EXPECTED_VERSION = "CPH2747_17.0.1.203(EX01)"
EXPECTED_MD5 = "a961d71af8960865d29b2c8e1000c98e"
EXPECTED_HOST = "gauss-compota-c-fr.allawnofs.com"
CORE_PARTITIONS = ("system", "system_ext", "product")
MAX_TRANSFER = 40 * 1024 * 1024
SAFE_COMPONENT = re.compile(rb"[A-Za-z0-9_.+@-]+")


class ReadBudget:
    def __init__(self, already_transferred):
        if not 0 <= already_transferred < MAX_TRANSFER:
            raise ValueError("Invalid previous transfer count")
        self.transferred = already_transferred

    def open(self, url, cancel=None):
        budget = self

        class BudgetReader(RangeReader):
            def read(self, size=-1):
                amount = self.size - self.pos
                if size >= 0:
                    amount = min(size, amount)
                if budget.transferred + max(0, amount) * 3 > MAX_TRANSFER:
                    raise ValueError("40 MiB aggregate transfer budget reached")
                before = self.transferred
                try:
                    return super().read(size)
                finally:
                    budget.transferred += self.transferred - before

        if self.transferred >= MAX_TRANSFER:
            raise ValueError("40 MiB aggregate transfer budget reached")
        self.transferred += 1
        return BudgetReader(url, cancel)


def find_vintf(reader, name):
    for location in (f"/{name}/etc/vintf", "/etc/vintf"):
        try:
            inode = reader.lookup(location)
        except (FileNotFoundError, NotADirectoryError):
            continue
        if stat.S_ISDIR(inode.mode):
            return location, inode
    return None, None


def scan_directory(reader, directory, image_path, output, entries, sparse=None, depth=0):
    if depth > 5:
        raise ValueError("VINTF directory traversal depth exceeded")
    for entry in reader.directory(directory):
        if not SAFE_COMPONENT.fullmatch(entry.name):
            continue
        name = entry.name.decode("ascii")
        file_path = image_path + "/" + name
        if entry.file_type == 2:
            inode = reader.inode(entry.inode_number)
            scan_directory(reader, inode, file_path, output, entries, sparse, depth + 1)
        elif name.endswith(".xml"):
            inode = reader.inode(entry.inode_number)
            record = {
                "path": file_path, "inode": inode.number, "layout": inode.layout,
                "size": inode.size, "status": "catalog_only",
            }
            entries.append(record)
            if not stat.S_ISREG(inode.mode):
                continue
            try:
                if inode.layout in (0, 2):
                    data = reader.file_data(inode)
                elif sparse is not None and inode.layout in (1, 3):
                    data = sparse.file_data(inode)
                else:
                    continue
            except (ErofsFormatError, OSError, ValueError, subprocess.TimeoutExpired) as error:
                record["recovery_error"] = type(error).__name__
                if type(error) in (ValueError, ErofsFormatError):
                    record["recovery_reason"] = str(error)
                continue
            destination = output / file_path.lstrip("/")
            destination.parent.mkdir(parents=True, exist_ok=True)
            destination.write_bytes(data)
            record["status"] = "recovered"


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-json", type=Path, required=True)
    parser.add_argument("--expected-manifest", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--partition", choices=CORE_PARTITIONS, action="append")
    parser.add_argument("--dump-tool", type=Path)
    parser.add_argument("--prior-transferred-bytes", type=int, default=0)
    args = parser.parse_args()
    signed = json.loads(args.source_json.read_text(encoding="utf-8-sig"))
    expected = json.loads(args.expected_manifest.read_text(encoding="utf-8-sig"))
    source = urlsplit(signed["url"])
    if (source.scheme != "https" or source.hostname != EXPECTED_HOST
            or signed["version"] != EXPECTED_VERSION or signed["md5"] != EXPECTED_MD5
            or expected["version"] != EXPECTED_VERSION):
        raise ValueError("Unexpected signed donor identity")
    args.output.mkdir(parents=True, exist_ok=False)

    budget = ReadBudget(args.prior_transferred_bytes)
    saved = payload.RangeReader
    try:
        payload.RangeReader = budget.open
        info = payload.inspect(signed["url"])
    finally:
        payload.RangeReader = saved
    records = {item["name"]: item for item in expected["partitions"]}
    selected = args.partition or CORE_PARTITIONS
    result = {
        "version": EXPECTED_VERSION, "verification": "fetched blob SHA-256, not complete image or OTA signature",
        "partitions": {},
    }
    with budget.open(signed["url"]) as stream, tempfile.TemporaryDirectory(dir=args.output) as staged:
        for partition in info.partitions:
            if partition.name not in selected:
                continue
            expected_partition = records[partition.name]
            if (partition.sha256 != expected_partition["sha256"]
                    or partition.size != expected_partition["image_bytes"]):
                raise ValueError(f"Partition identity changed: {partition.name}")
            operations = OtaPartitionReader(stream, info, partition)
            entries = []
            record = {"entries": entries}
            result["partitions"][partition.name] = record
            try:
                reader = ErofsReader(operations)
                location, directory = find_vintf(reader, partition.name)
                record["path"] = location
                if directory is not None:
                    sparse = None
                    if args.dump_tool:
                        image = Path(staged) / (partition.name + ".img")
                        sparse = SparseErofsExtractor(reader, image, args.dump_tool)
                    scan_directory(reader, directory, location, args.output / partition.name, entries, sparse)
                record["status"] = "cataloged" if location else "directory_absent"
            except (OSError, ValueError) as error:
                record["status"] = type(error).__name__
                if type(error) in (ValueError, ErofsFormatError):
                    record["reason"] = str(error)
            record["operation_bytes"] = operations.downloaded_bytes
            record["verified_operations"] = operations.verified_operations
    result["transferred_bytes"] = budget.transferred - args.prior_transferred_bytes
    result["aggregate_transferred_bytes"] = budget.transferred
    (args.output / "inventory.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    for name, record in result["partitions"].items():
        count = sum(item["status"] == "recovered" for item in record["entries"])
        print(f"{name}: {record['status']}, {len(record['entries'])} XML entries, {count} recovered")
    print(f"Transferred {result['transferred_bytes']:,} response bytes, {budget.transferred:,} aggregate")


if __name__ == "__main__":
    try:
        main()
    except Exception as error:
        # Request exceptions may contain the signed URL.
        print(type(error).__name__)
        raise SystemExit(1)
