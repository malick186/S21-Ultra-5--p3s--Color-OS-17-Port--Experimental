#!/usr/bin/env python3
"""Create one V5 policy-only ext4 partition and its checked RC6 OTA block stream."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import tempfile
from zipfile import ZipFile


PROJECT = Path(__file__).resolve().parent.parent
SIGNING = PROJECT / "release-signing"
BUILD = runpy.run_path(str(SIGNING / "build-signed-package.py"))
AVB_BUILD = runpy.run_path(str(SIGNING / "avb-components.py"))
EXT4 = runpy.run_path(str(PROJECT / "policy-release/compiler/Stage-SplitPolicyFixture.py"))
ROOT = "/etc/selinux"
BLOCK = 4096
RC5 = {
    "odm": (4194304, 4239360, "1768c3e0d35184714bbb6b1bded0a097926e6ef5f465971999bc2e6b4f009708"),
    "vendor": (1715347456, 1728868352, "c6d8ac1de20636c60540177c7c1068456d4999d56be523045a4880d47fc9e7a6"),
}
TARGETS = {
    "odm": {
        "precompiled_sepolicy": "b9137667beb4792609d5335a7f04ce7c58f86bd0733c30c9ec3eaa4903ec9e95",
        "odm_sepolicy.cil": "7d2315760e674cd65b0dacc8df4be19a325e7bed96e9bdcf0568c4e60760d939",
    },
    "vendor": {
        "plat_pub_versioned.cil": "5418620a26fcbe0b278e79b71d033e9e2c2c94c418e526a91589fec2c98b9fef",
    },
}
EXPECTED_LABEL = {
    "odm": b"u:object_r:sepolicy_file:s0\0",
    "vendor": b"u:object_r:vendor_configs_file:s0\0",
}


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def run(*args, **kwargs):
    return subprocess.run(args, capture_output=True, check=True, env=dict(os.environ, LC_ALL="C"), **kwargs)


def inspect_archive(archive, name):
    raw_size, partition_size, expected = RC5[name]
    receipt = load(archive.with_suffix(".zip.receipt.json"))
    with ZipFile(archive) as source:
        manifest = json.loads(source.read("p3s-image-manifest.json"))
        transfer = source.read(f"{name}.transfer.list")
        patch = source.read(f"{name}.patch.dat")
        size = source.getinfo(f"{name}.new.dat.br").file_size
    record = {"bytes": partition_size, "sha256": expected}
    if (receipt["scope"] != "owner-unlocked-legacy-c2-rc5" or receipt["partitions"][name] != record
            or manifest["partitions"][name] != record or transfer != BUILD["transfer"](partition_size).encode()
            or patch):
        raise ValueError(f"The published RC5 {name} image, geometry or contiguous transfer list changed")
    return transfer, patch, size


def copy_ext4_prefix(name, output):
    raw_size, partition_size, expected = RC5[name]
    pieces = load(SIGNING / "owner-rom-avb/package-source-plan.json")["dynamic_inputs"][name]
    raw_before, tail_before = [Path(piece["path"]) for piece in pieces]
    original_tail = tail_before.read_bytes()
    if (pieces[0]["bytes"] != raw_size or pieces[1]["bytes"] != partition_size - raw_size
            or len(original_tail) != pieces[1]["bytes"] or sha(original_tail) != pieces[1]["sha256"]):
        raise ValueError(f"The retained split {name} source geometry changed")
    fingerprint = hashlib.sha256()
    with raw_before.open("rb") as source, output.open("xb") as image:
        pending = raw_size
        while pending:
            chunk = source.read(min(pending, 1 << 20))
            if not chunk:
                raise ValueError(f"Premature end in retained {name} filesystem")
            image.write(chunk)
            fingerprint.update(chunk)
            pending -= len(chunk)
    if fingerprint.hexdigest() != pieces[0]["sha256"]:
        raise ValueError(f"The exact archived {name} ext4 prefix changed")
    fingerprint.update(original_tail)
    if fingerprint.hexdigest() != expected:
        raise ValueError(f"The retained {name} ext4 plus integrity tail differs from the actual RC5 delivery")
    with output.open("rb") as image:
        image.seek(1080)
        if image.read(2) != b"\x53\xef":
            raise ValueError(f"The exact archived {name} filesystem must be ext4")
    return raw_before, original_tail


def filesystem_geometry(path):
    fields = run("dumpe2fs", "-h", str(path), text=True).stdout
    count = int(re.search(r"(?m)^Block count:\s+(\d+)", fields)[1])
    size = int(re.search(r"(?m)^Block size:\s+(\d+)", fields)[1])
    identity = re.search(r"(?m)^Filesystem UUID:\s+(\S+)", fields)[1]
    return count, size, identity


def metadata_blocks(image):
    entries = run("dumpe2fs", "-g", str(image), text=True).stdout.splitlines()
    blocks = set()
    table_starts = set()
    for line in entries:
        fields = line.split(":")
        if len(fields) != 7 or not fields[0].isdigit():
            continue
        table_starts.add(int(fields[-1]))
        for value in fields[2:]:
            if value == "-1":
                continue
            start, _, end = value.partition("-")
            blocks.update(range(int(start), int(end or start) + 1))
    # The machine-readable list records only the first block of each inode table.
    verbose = run("dumpe2fs", str(image), text=True).stdout
    tables = re.findall(r"(?m)^  Inode table at (\d+)(?:-(\d+))? ", verbose)
    if not blocks or 0 not in blocks or not table_starts or {int(a) for a, _ in tables} != table_starts:
        raise ValueError("Could not map the complete ext4 metadata block ranges")
    for start, end in tables:
        blocks.update(range(int(start), int(end or start) + 1))
    return blocks


def inode_blocks(image, paths):
    blocks = set()
    for path in paths:
        numbers = EXT4["debugfs"](image, f"blocks {path}").split()
        if not numbers or not all(number.isdecimal() for number in numbers):
            raise ValueError(f"Cannot map the data and extent blocks for {path}")
        blocks.update(map(int, numbers))
    return blocks


def inventory(image, directory=ROOT):
    files = {}
    for line in EXT4["debugfs"](image, f"ls -p {directory}").splitlines():
        if not line.startswith("/"):
            continue
        _, inode, mode, uid, gid, filename, size, _ = line.split("/")
        if filename in (".", ".."):
            continue
        path = f"{directory}/{filename}"
        relative = path.removeprefix(f"{ROOT}/")
        if mode.startswith("04"):
            details = EXT4["debugfs"](image, f"stat {path}").encode()
            files[relative] = (inode, mode, uid, gid, sha(details))
            files.update(inventory(image, path))
            continue
        if not mode.startswith("100"):
            raise ValueError(f"Unexpected non-regular file in the SELinux directory: {filename}")
        payload = run("debugfs", "-R", f"cat {path}", str(image)).stdout
        if len(payload) != int(size):
            raise ValueError(f"Short ext4 read from {path}")
        files[relative] = (inode, mode, uid, gid, sha(payload))
    return files


def change_block_audit(base, result, target_blocks, fs_bytes):
    touches = 0
    scratch = []
    with base.open("rb") as original, result.open("rb") as modified:
        for start in range(0, fs_bytes, 1 << 20):
            amount = min(1 << 20, fs_bytes - start)
            before, after = original.read(amount), modified.read(amount)
            if len(before) != amount or len(after) != amount:
                raise ValueError("A verified ext4 footprint is truncated")
            if before == after:
                continue
            for position in range(0, amount, BLOCK):
                if before[position:position + BLOCK] != after[position:position + BLOCK]:
                    block = (start + position) // BLOCK
                    if block not in target_blocks:
                        statuses = [EXT4["debugfs"](image, f"testb {block}").strip() for image in (base, result)]
                        if statuses != [f"Block {block} not in use"] * 2:
                            raise ValueError(f"Unexpected change to an unrelated allocated ext4 block {block}")
                        scratch.append(block)
                    touches += 1
    return touches, scratch


def install(image, base, updates, name, work, *, expected_hashes=None):
    if expected_hashes is None:
        expected_hashes = TARGETS[name]
    core, xattrs, commands = {}, {}, []
    paths = [ROOT] + [f"{ROOT}/{leaf}" for leaf in updates]
    permitted = metadata_blocks(image) | inode_blocks(image, paths)
    before = inventory(image)
    directory = EXT4["debugfs"](image, f"stat {ROOT}")
    dir_times = re.findall(r"(?m)^\s*(ctime|atime|mtime|crtime): (0x[0-9a-f]+):0{8}\s",
                           directory)
    if len(dir_times) != 4:
        raise ValueError("Cannot preserve the four SELinux directory timestamps")
    for leaf, payload in updates.items():
        path = f"{ROOT}/{leaf}"
        copied = work / f"{leaf}.v5-input"
        shutil.copyfile(payload, copied)
        if EXT4["digest"](copied) != expected_hashes[leaf]:
            raise ValueError(f"The staged policy input for {path} changed during the copy")
        attrs = {}
        current = EXT4["stat_metadata"](image, path)
        for attr, size in current["xattr_sizes"].items():
            filename = work / f"{leaf}.{attr}.original"
            EXT4["read_xattr"](image, path, attr, filename, size)
            attrs[attr] = filename
        if attrs["security.selinux"].read_bytes() != EXPECTED_LABEL[name]:
            raise ValueError(f"The precise old {path} SELinux type changed")
        core[leaf], xattrs[leaf] = current, attrs
        commands.extend(EXT4["edit_commands"](path, copied, current, attrs, True))
    commands.extend(f"set_inode_field {ROOT} {field} {value}" for field, value in dir_times)
    edits = work / "debugfs.edits"
    edits.write_text("\n".join(commands) + "\n")
    edited = subprocess.run(["debugfs", "-w", "-f", str(edits), str(image)], capture_output=True,
                            check=True, env=dict(os.environ, LC_ALL="C", E2FSPROGS_FAKE_TIME="1230753600"))
    (work / "debugfs.log").write_bytes(edited.stdout + edited.stderr)
    after = inventory(image)
    if before.keys() != after.keys() or EXT4["debugfs"](image, f"stat {ROOT}") != directory:
        raise ValueError("The labeled SELinux directory inventory or metadata changed")
    file_receipts = {}
    for leaf, prior in before.items():
        current = after[leaf]
        if leaf not in updates:
            if current != prior:
                raise ValueError(f"Unrelated policy inode or content changed for {leaf}")
            continue
        expected = EXT4["digest"](work / f"{leaf}.v5-input")
        path = f"{ROOT}/{leaf}"
        if current[-1] != expected or EXT4["stat_metadata"](image, path) != core[leaf]:
            raise ValueError(f"New {path} content or preserved metadata differs")
        if current[-1] == prior[-1]:
            raise ValueError(f"The proposed {name} still contains the old policy input at {path}")
        for attr, saved in xattrs[leaf].items():
            checked = work / f"{leaf}.{attr}.readback"
            EXT4["read_xattr"](image, path, attr, checked, core[leaf]["xattr_sizes"][attr])
            if checked.read_bytes() != saved.read_bytes():
                raise ValueError(f"The exact {path} {attr} bytes changed")
        file_receipts[path] = {"before_sha256": prior[-1], "after_sha256": expected,
                               "metadata": core[leaf], "label": EXPECTED_LABEL[name].rstrip(b"\0").decode()}
    allowed = permitted | metadata_blocks(image) | inode_blocks(image, paths)
    return file_receipts, change_block_audit(base, image, allowed, RC5[name][0])


def tail_descriptor(avbtool, raw, original_tail, name):
    module = runpy.run_path(str(avbtool))
    avb = module["Avb"]()
    footer = module["AvbFooter"](original_tail[-64:])
    metadata = footer.vbmeta_offset - RC5[name][0]
    if metadata < 0 or metadata + footer.vbmeta_size > len(original_tail) - 64:
        raise ValueError(f"Invalid RC5 {name} standalone footer")
    blob = original_tail[metadata:metadata + footer.vbmeta_size]
    header = module["AvbVBMetaHeader"](blob[:256])
    start = 256 + header.authentication_data_block_size + header.descriptors_offset
    descriptor, = module["parse_descriptors"](blob[start:start + header.descriptors_size])
    old, size, repeated = AVB_BUILD["make_hashtree_tail"](module, avb, raw, name, descriptor.salt)
    if old.encode() != descriptor.encode() or size != RC5[name][0] or repeated != original_tail:
        raise ValueError("The canonical algorithm did not reproduce the exact old standalone integrity tail")
    return module, avb, descriptor.salt


def compress_staged(name, raw, tail, compressed):
    pieces = [{"path": str(path), "bytes": path.stat().st_size, "sha256": EXT4["digest"](path)}
              for path in (raw, tail)]
    written = hashlib.sha256()

    def chunks():
        for data in BUILD["chunk_stream"](pieces):
            written.update(data)
            yield data

    with compressed.open("xb") as out:
        BUILD["compressed_stream"](chunks(), ["-q", "1", "-c"], lambda raw_out: shutil.copyfileobj(raw_out, out))
    recovered = hashlib.sha256()
    length = 0

    def hash_readback(raw_in):
        nonlocal length
        while data := raw_in.read(1 << 20):
            recovered.update(data)
            length += len(data)

    with compressed.open("rb") as data:
        BUILD["compressed_stream"](iter(lambda: data.read(1 << 20), b""), ["-d", "-c"], hash_readback)
    if recovered.digest() != written.digest() or length != RC5[name][1]:
        raise ValueError(f"The new {name} Brotli transfer failed full partition SHA readback")
    return written.hexdigest(), pieces


def stage(name, archive, output, avbtool, updates):
    if (updates.keys() != TARGETS[name].keys()
            or any(not path.is_file() or EXT4["digest"](path) != TARGETS[name][leaf]
                   for leaf, path in updates.items())):
        raise ValueError(f"Expected the exact new V5 source files for {name}")
    if output.exists() or not output.parent.is_dir():
        raise FileExistsError("Give an unused partition output inside an already created scratch directory")
    transfer, patch, old_size = inspect_archive(archive, name)
    with tempfile.TemporaryDirectory(prefix=f"rc6-{name}-", dir=output.parent) as directory:
        work = Path(directory)
        staged = work / "candidate"
        staged.mkdir()
        raw = staged / f"{name}.ext4"
        before, original_tail = copy_ext4_prefix(name, raw)
        precheck = run("e2fsck", "-fn", str(raw))
        before_geo = filesystem_geometry(raw)
        if before_geo[0] * before_geo[1] != RC5[name][0] or before_geo[1] != BLOCK:
            raise ValueError("The retained ext4 filesystem has a different payload boundary")
        module, avb, salt = tail_descriptor(avbtool, raw, original_tail, name)
        files, (blocks, free_scratch) = install(raw, before, updates, name, work)
        after_geo = filesystem_geometry(raw)
        aftercheck = run("e2fsck", "-fn", str(raw))
        if before_geo != after_geo or raw.stat().st_size != RC5[name][0]:
            raise ValueError("The ext4 UUID, filesystem size or block size changed")
        if name == "odm":
            checker = PROJECT / "policy-release/check-release-policy"
            policy = run(str(checker), str(work / "precompiled_sepolicy.v5-input"), "--require-enforcing")
            (staged / "compiled-policy-gate.txt").write_bytes(policy.stdout)
        _, size, integrity = AVB_BUILD["make_hashtree_tail"](module, avb, raw, name, salt)
        if size != RC5[name][0] or len(integrity) != len(original_tail):
            raise ValueError("The complete V5 image would change its exact old partition allocation")
        tail = staged / f"{name}.avb-tail"
        tail.write_bytes(integrity)
        compressed = staged / f"{name}.new.dat.br"
        result, pieces = compress_staged(name, raw, tail, compressed)
        with raw.open("ab") as image:
            image.write(integrity)
        complete = staged / f"{name}.img"
        raw.replace(complete)
        tail.unlink()
        if complete.stat().st_size != RC5[name][1] or EXT4["digest"](complete) != result:
            raise ValueError("The complete raw partition failed its exact post-append readback")
        (staged / f"{name}.transfer.list").write_bytes(transfer)
        (staged / f"{name}.patch.dat").write_bytes(patch)
        (staged / "debugfs.log").write_bytes((work / "debugfs.log").read_bytes())
        (staged / "e2fsck-before.log").write_bytes(precheck.stdout + precheck.stderr)
        (staged / "e2fsck-after.log").write_bytes(aftercheck.stdout + aftercheck.stderr)
        wire_sha = EXT4["digest"](compressed)
        receipt = {"partition": name, "revision": "v5", "filesystem": "ext4",
                   "filesystem_uuid": before_geo[2], "filesystem_bytes": size, "block_size": BLOCK,
                   "bytes": RC5[name][1], "blocks": RC5[name][1] // BLOCK, "sha256": result,
                   "source_rc5_partition_sha256": RC5[name][2], "changed_ext4_blocks": blocks,
                   "changed_allocator_scratch_blocks_free_before_and_after": free_scratch,
                   "file_edits": files, "ext4_check_passed": True, "exact_brotli_readback": True,
                   "compressed_bytes": compressed.stat().st_size,
                   "compressed_sha256": wire_sha, "original_compressed_bytes": old_size,
                   "original_transfer_list_preserved": True, "external_vbmeta_replaced": False,
                   "local_hashtree_rebuilt": True, "image_path": str((output / complete.name).resolve()),
                   "image_sha256": result, "image_bytes": RC5[name][1],
                   "data_path": str((output / compressed.name).resolve()),
                   "data_sha256": wire_sha, "data_bytes": compressed.stat().st_size,
                   "transfer_list_sha256": sha(transfer),
                   "pieces": [{"kind": kind, "bytes": piece["bytes"], "sha256": piece["sha256"]}
                              for kind, piece in zip(("ext4", "integrity_tail"), pieces, strict=True)]}
        (staged / "partition-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.replace(output)
    print(f"{name} {result} ({receipt['bytes']} bytes; {receipt['compressed_bytes']} Brotli bytes)", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, nargs="?")
    parser.add_argument("partition", choices=sorted(RC5), nargs="?")
    parser.add_argument("output", type=Path, nargs="?")
    parser.add_argument("--avbtool", type=Path)
    parser.add_argument("--policy", type=Path)
    parser.add_argument("--odm-cil", type=Path)
    parser.add_argument("--vendor-bridge", type=Path)
    parser.add_argument("--combine", nargs=3, type=Path, metavar=("VENDOR", "ODM", "OUTPUT"))
    args = parser.parse_args()
    if args.combine:
        vendor, odm, output = args.combine
        records = [load(path) for path in (vendor, odm)]
        parts = {item["partition"]: item for item in records}
        if set(parts) != set(RC5) or any(item.get("revision") != "v5" for item in records):
            raise ValueError("The combined receipt needs both exact V5 vendor and ODM receipts")
        for name, item in parts.items():
            verified = {leaf.removeprefix(f"{ROOT}/"): row["after_sha256"]
                        for leaf, row in item["file_edits"].items()}
            if (verified != TARGETS[name] or item["image_bytes"] != RC5[name][1]
                    or item["source_rc5_partition_sha256"] != RC5[name][2]
                    or not item["exact_brotli_readback"] or not item["ext4_check_passed"]):
                raise ValueError(f"The staged {name} receipt differs from the fixed V5 policy and RC5 geometry")
        selected = parts["odm"]["file_edits"][ROOT + "/precompiled_sepolicy"]["after_sha256"]
        with output.open("x") as file:
            json.dump({"policy_sha256": selected, "partitions": parts}, file, indent=2)
        return
    if not all((args.archive, args.partition, args.output, args.avbtool)):
        parser.error("Provide the RC5 archive, target partition, output directory and actual avbtool")
    if args.partition == "odm" and args.policy and args.odm_cil and not args.vendor_bridge:
        updates = dict(precompiled_sepolicy=args.policy)
        updates["odm_sepolicy.cil"] = args.odm_cil
    elif args.partition == "vendor" and args.vendor_bridge and not args.policy and not args.odm_cil:
        updates = {"plat_pub_versioned.cil": args.vendor_bridge}
    else:
        parser.error("ODM needs --policy and --odm-cil; vendor needs --vendor-bridge")
    stage(args.partition, args.archive, args.output, args.avbtool, updates)


if __name__ == "__main__":
    main()
