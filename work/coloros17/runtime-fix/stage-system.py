#!/usr/bin/env python3
"""Record Android file metadata and stage the small p3s ARM32 system additions."""

import argparse
from hashlib import file_digest, sha256
from io import BytesIO
import json
from pathlib import Path
import re
import subprocess
import tarfile


ALIASES = {
    "/system/bin/linker": "/apex/com.android.runtime/bin/linker",
    "/system/lib/libc.so": "/apex/com.android.runtime/lib/bionic/libc.so",
    "/system/lib/libdl.so": "/apex/com.android.runtime/lib/bionic/libdl.so",
    "/system/lib/libdl_android.so": "/apex/com.android.runtime/lib/bionic/libdl_android.so",
    "/system/lib/libm.so": "/apex/com.android.runtime/lib/bionic/libm.so",
}
VNDK_SHA256 = "189ea2aab862412c0a19e1af811542d8d4051980560cd0c53c6733bcf39e79f5"


def file_sha256(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def metadata(extractor, prior_system, path):
    output = subprocess.check_output([extractor, "-i", prior_system, "-P", path], text=True)
    found = re.search(r"type=(\w+).*fsConfig=\[(\S+) (\d+) (\d+) (\d+)\] seLabel=\[(u:[^\]]+)\]", output)
    if found is None or found[2] != path:
        raise ValueError(f"Missing original p3s metadata for {path}")
    return {"type": found[1], "uid": int(found[3]), "gid": int(found[4]), "mode": found[5], "selinux": found[6]}


def add_member(archive, path, attributes, source=None, target=None):
    entry = tarfile.TarInfo(path.removeprefix("/"))
    entry.uid = attributes["uid"]
    entry.gid = attributes["gid"]
    entry.mode = int(attributes["mode"], 8)
    entry.pax_headers = {"SCHILY.xattr.security.selinux": attributes["selinux"] + "\0"}
    if target is not None:
        if attributes["type"] != "LINK":
            raise ValueError(f"Original p3s input is not a link at {path}")
        entry.type = tarfile.SYMTYPE
        entry.linkname = target
        archive.addfile(entry)
        return {**attributes, "symlink": target}
    if attributes["type"] != "FILE" or source is None:
        raise ValueError(f"Original p3s input is not a regular file at {path}")
    blob = source.read_bytes()
    if blob[:6] != b"\x7fELF\x01\x01" or blob[18:20] != b"\x28\x00":
        raise ValueError(f"Expected ARM32 ELF at {path}")
    entry.size = len(blob)
    archive.addfile(entry, BytesIO(blob))
    return {**attributes, "bytes": len(blob), "sha256": sha256(blob).hexdigest()}


def stage(args):
    output = args.output
    output.mkdir()
    extractor = args.android_tools / "extract.erofs"
    dump_erofs = args.android_tools / "dump.erofs"
    archive_path = output / "system-ARM32-additions.tar"
    records = {}
    with tarfile.open(archive_path, "x", format=tarfile.PAX_FORMAT) as archive:
        for path, expected_target in ALIASES.items():
            raw_target = subprocess.check_output([dump_erofs, "--cat", f"--path={path}", args.prior_system], text=True)
            if raw_target != expected_target:
                raise ValueError(f"Unexpected original alias target at {path}")
            records[path] = add_member(archive, path, metadata(extractor, args.prior_system, path), target=raw_target)
        for library in sorted(args.p3s_lib.glob("*.so")):
            path = f"/system/lib/{library.name}"
            records[path] = add_member(archive, path, metadata(extractor, args.prior_system, path), source=library)
    with tarfile.open(archive_path) as archive:
        if {item.name for item in archive} != {path.removeprefix("/") for path in records}:
            raise ValueError("ARM32 tar entries differ from expected paths")
        for path, entry in records.items():
            member = archive.getmember(path.removeprefix("/"))
            if (member.uid, member.gid, member.mode, member.pax_headers["SCHILY.xattr.security.selinux"]) != (
                entry["uid"], entry["gid"], int(entry["mode"], 8), entry["selinux"] + "\0"
            ):
                raise ValueError(f"ARM32 tar metadata differs at {path}")
            if member.issym():
                if member.linkname != entry["symlink"]:
                    raise ValueError(f"ARM32 tar symlink differs at {path}")
            else:
                content = archive.extractfile(member)
                if content is None or sha256(content.read()).hexdigest() != entry["sha256"]:
                    raise ValueError(f"ARM32 tar contents differ at {path}")

    vndk_hash = file_sha256(args.vndk_apex)
    if vndk_hash != VNDK_SHA256:
        raise ValueError("VNDK APEX differs from the confirmed prior p3s bytes")
    vndk_meta = metadata(extractor, args.prior_system, "/system/system_ext/apex/com.android.vndk.v30.apex")
    report = {
        "model": "SM-G998B",
        "scope": "Host staging archive. Copy the original signed VNDK APEX separately and build a factory-signed runtime APEX for a verified system image.",
        "system_tar_sha256": file_sha256(archive_path),
        "system_entries": records,
        "vndk_apex": {**vndk_meta, "partition": "system_ext", "partition_relative_path": "apex/com.android.vndk.v30.apex", "sha256": vndk_hash},
        "runtime_apex": {"partition": "system", "partition_relative_path": "system/apex/com.android.runtime.apex", "uses_separate_avb_and_container_signatures": True},
    }
    (output / "stage.json").write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(records)} ARM32 tar file and symlink entries")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("prior_system", type=Path)
    parser.add_argument("p3s_lib", type=Path)
    parser.add_argument("vndk_apex", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--android-tools", type=Path, default=Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin"))
    stage(parser.parse_args())


if __name__ == "__main__":
    main()
