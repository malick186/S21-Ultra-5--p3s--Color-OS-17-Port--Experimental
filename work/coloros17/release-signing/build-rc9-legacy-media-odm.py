#!/usr/bin/env python3
"""Stage a guarded enforcing ODM for legacy audio and codec shared memory."""

import argparse
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
BASE = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
STAGE, CAMERA, EXT4, AUDIO = (BASE[name] for name in ("STAGE", "CAMERA", "EXT4", "AUDIO"))
SOURCE = "d9ba11a70bdad946311f1d0a125d29d2d14d3df8fe351e96729d4fdf9bccab82"
CIL = "5bfd1dd8060f153549d156bb7d7f47efa233b6b6d908b0d9b69781e6a84c04d3"
POLICY = "a15d424cb6f900614cf1ed89529707596a0761628e77b8954984d0a0486ceeb2"
SYSTEM = "a27bfae250540e8dd41db6baf8fa730b3dacb890ede8b9d61c889614f5ade8f1"
COMPANIONS = {**BASE["COMPANIONS"], "system": SYSTEM}
ALLOCATOR = "hal_allocator_default"
BUFFER = "p3s_hidl_ashmem_tmpfs"
AUDIO_BUFFER = "audioserver_tmpfs"
USERS = (ALLOCATOR, "mediaserver", "mediacodec")
ACCESS = frozenset(("getattr", "map", "read", "write"))
DECLARE_BUFFER = f"(type {BUFFER})\n(roletype object_r {BUFFER})\n"
RULES = (
    DECLARE_BUFFER + f"(typetransition {ALLOCATOR} tmpfs file {BUFFER})\n"
    + "".join(f"(allow {domain} {BUFFER} (file ({' '.join(sorted(ACCESS))})))\n" for domain in USERS)
    + f"(typeattributeset mlstrustedobject ({AUDIO_BUFFER}))\n"
)


def audit_policy(before, declared, after, inputs):
    # The raw comparator requires the same concrete type inventory on both sides.
    compare = subprocess.run([PROJECT / "rc6-policy/compare-property-policy", declared, after],
                             capture_output=True, text=True, check=False)
    actual = {}
    for line in compare.stdout.splitlines():
        row = line.split("\t")
        if row[0] == "SUMMARY":
            if row[-2:] != ["0", "12"]:
                raise ValueError(f"Unexpected raw authorization count: {line}")
        elif len(row) == 8 and row[0] == "AV" and row[3:5] == ["file", "00000000"] and not row[6]:
            actual[tuple(row[1:4])] = set(row[7].split())
        else:
            raise ValueError(f"Unexpected raw policy authorization: {line}")
    if compare.returncode != 1 or actual != {(domain, BUFFER, "file"): ACCESS for domain in USERS}:
        raise ValueError(f"Unexpected compiled permissions:\n{compare.stdout}\n{compare.stderr}")

    query = STAGE["FMQ"]["query"]
    source = [path.read_text() for path in inputs]
    decls = sorted({name for item in source for name in re.findall(r"^\(type (\S+)\)$", item, re.M)})
    is_domain = query(before, [f"match\t{kind}\tdomain\t{kind}\n" for kind in decls])
    domains = sorted({kind for kind, match in is_domain.items() if match == ["match"]} | set(USERS))
    is_app = query(before, [f"match\t{kind}\tappdomain\t{kind}\n" for kind in domains])
    levels = [(domain, level) for domain in domains for level in
              (("s0", "s0:c7,c256,c510,c768") if is_app[domain] == ["match"] else ("s0",))]
    permissions = {perm for row in re.findall(r"^\((?:class|common) file \(([^\n()]+)\)\)", source[0], re.M)
                   for perm in row.split()}
    if not ACCESS <= permissions or not any(name == "untrusted_app" for name, _ in levels):
        raise ValueError("Incomplete audio policy audit input")

    requests = []
    cases = []
    equivalent = ACCESS
    for domain, level in levels:
        context = f"u:r:{domain}:{level}"
        for perm in sorted(permissions):
            key = f"{domain}/{level}/{perm}"
            requests.append(f"permit\tlegacy/{key}\t{context}\tu:object_r:{AUDIO_BUFFER}:s0\tfile\t{perm}\n")
            requests.append(f"permit\tnew/{key}\t{context}\tu:object_r:{BUFFER}:s0\tfile\t{perm}\n")
            if perm in equivalent:
                requests.append(f"permit\tdonor/{key}\t{context}\tu:r:audioserver:s0\tmemfd_file\t{perm}\n")
            cases.append((domain, level, perm, key))
    for name in (ALLOCATOR, "audioserver", "hal_audio_default", "hal_camera_default", "system_server"):
        requests.append(f"transition\tlabel/{name}\tu:r:{name}:s0\tu:object_r:tmpfs:s0\tfile\n")
    for name in USERS[1:]:
        requests.append(f"permit\tfd/{name}\tu:r:{name}:s0\tu:r:{ALLOCATOR}:s0\tfd\tuse\n")
    old = query(before, [request for request in requests if not request.startswith("permit\tnew/")])
    new = query(after, requests)
    count = 0
    for domain, level, perm, key in cases:
        if (new[f"new/{key}"][0] == "allowed") != (domain in USERS and level == "s0" and perm in ACCESS):
            raise ValueError(f"Unexpected new allocator buffer decision: {key}")
        old_allow, new_allow = (table[f"legacy/{key}"][0] == "allowed" for table in (old, new))
        if old_allow != new_allow:
            if old_allow or perm not in equivalent or old[f"donor/{key}"][0] != "allowed":
                raise ValueError(f"Audio change exceeds the donor memfd access for {key}")
            count += 1
    first = f"label/{ALLOCATOR}"
    if (old[first] != ["transition", "u:object_r:tmpfs:s0"]
            or new[first] != ["transition", f"u:object_r:{BUFFER}:s0"]
            or any(old[key] != value for key, value in new.items() if key.startswith("label/") and key != first)
            or any(new[f"fd/{name}"][0] != "allowed" for name in USERS[1:]) or count < 1):
        raise ValueError("Allocator label, descriptor, or audio behavior did not match the proposed repair")
    subprocess.run([PROJECT / "policy-release/check-release-policy", after, "--require-enforcing"], check=True)
    return {"raw_delta": compare.stdout.splitlines(), "contexts_audited": len(levels),
            "legacy_audio_decisions_restored": count, "buffer_type": BUFFER}


def build(source, updater, output):
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise FileExistsError("Choose a new output directory")
    AUDIO["check_digest"](source, SOURCE)
    core, size, _ = EXT4["RC5"]["odm"]
    raw = source.read_bytes()
    if len(raw) != size:
        raise ValueError("Unexpected ODM size")
    pins = [(digest, AUDIO["WORKSPACE"] / path) for digest, path in
            (line.split(maxsplit=1) for line in AUDIO["INPUT_PINS"].read_text().splitlines())]
    if len(pins) != 11 or pins[0][0] != AUDIO["COMPILER_SHA"]:
        raise ValueError("Unexpected strict policy compiler inputs")
    for digest, path in pins:
        AUDIO["check_digest"](path, digest)
    compiler, inputs = pins[0][1], [path for _, path in pins[1:-1]]
    avbtool = STAGE["AVBTOOL"]
    h264 = CAMERA["H264"]
    run = EXT4["run"]
    package = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    with tempfile.TemporaryDirectory(prefix="rc9-legacy-media-", dir=output.parent) as directory:
        scratch = Path(directory)
        release = scratch / "verified"
        release.mkdir()
        original, final = scratch / "original.ext4", release / "odm.img"
        original.write_bytes(raw[:core])
        final.write_bytes(raw[:core])
        run("e2fsck", "-fn", original)
        avb, builder, salt = EXT4["tail_descriptor"](avbtool, original, raw[core:], "odm")
        cil_before = scratch / "base.cil"
        cil_before.write_bytes(STAGE["cat"](original, "/etc/selinux/odm_sepolicy.cil"))
        AUDIO["check_digest"](cil_before, CIL)
        compile_policy = AUDIO["compile_policy"]
        baseline = compile_policy(compiler, inputs, cil_before)
        AUDIO["check_digest"](baseline, POLICY)
        if STAGE["cat"](original, "/etc/selinux/precompiled_sepolicy") != baseline.read_bytes():
            raise ValueError("The source compiled policy does not match the pinned source CIL")
        prefix = cil_before.read_bytes().rstrip(b"\n") + b"\n"
        declaration = scratch / "buffer-declaration.cil"
        declaration.write_bytes(prefix + DECLARE_BUFFER.encode())
        declared = compile_policy(compiler, inputs, declaration)
        cil = scratch / "legacy-media.cil"
        cil.write_bytes(prefix + RULES.encode())
        policy = compile_policy(compiler, inputs, cil)
        print("Auditing allocator and app audio permissions", flush=True)
        audit = audit_policy(baseline, declared, policy, [*inputs, cil_before])
        updates = dict(zip(AUDIO["POLICY_FILES"], (cil, policy), strict=True))
        hashes = {name: AUDIO["digest"](path) for name, path in updates.items()}
        edits, (changed, free) = EXT4["install"](final, original, updates, "odm", scratch, expected_hashes=hashes)
        if not changed or free or EXT4["filesystem_geometry"](original) != EXT4["filesystem_geometry"](final):
            raise ValueError("Unexpected ODM filesystem delta")
        tree = STAGE["audit_tree"](original, final, edits, scratch)
        run("e2fsck", "-fn", final)
        _, length, tail = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, final, "odm", salt)
        if length != core or len(tail) != len(raw) - core:
            raise ValueError("Unexpected ODM AVB geometry")
        with final.open("ab") as stream:
            stream.write(tail)
        run(sys.executable, avbtool, "verify_image", "--image", final)
        h264["check_footers"](source, final, "odm", core)
        final_hash = AUDIO["digest"](final)
        paths = ["/etc/selinux", *(f"/etc/selinux/{name}" for name in updates)]
        allowed = set().union(*(EXT4["metadata_blocks"](image) | EXT4["inode_blocks"](image, paths)
                               for image in (source, final)))
        mounts = AUDIO["MOUNTS"]

        def guard(old, new):
            return BASE["PROFILE"]["guard"](old, new, size, COMPANIONS, mount_pattern=mounts,
                                            description="RC9 legacy media buffers",
                                            physical_companions=CAMERA["PHYSICAL_COMPANIONS"])

        package["build_pair"](
            updater, source, final, release, partition="odm", label="legacy-media-odm", mount_pattern=mounts,
            expected_hashes=(SOURCE, final_hash), image_bytes=size, include_preflight=True, reproducible=True,
            validate_delta=lambda ranges, _, block: h264["verify_ranges"](
                ranges, block, core, size, (changed, allowed)),
            guard_factory=guard, companion_hashes=COMPANIONS,
        )
        receipt = {"source_odm_sha256": SOURCE, "odm_sha256": final_hash,
                   "policy_sha256": AUDIO["digest"](policy), "enforcing_gate_passed": True,
                   "policy_audit": audit, "preserved_tree": tree, "changed_blocks": changed,
                   "live_playback_verified": False}
        (release / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        release.rename(output)
    print(f"Verified legacy media ODM {final_hash}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for arg in ("source", "updater", "output"):
        parser.add_argument(f"--{arg}", type=Path, required=True)
    build(**vars(parser.parse_args()))
