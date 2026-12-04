#!/usr/bin/env python3
"""Build the owner-signed RC9 Bluetooth audio queue ODM update and rollback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
CAMERA = runpy.run_path(str(HERE / "package-rc9-native-camera-fmq.py"))
STAGE = CAMERA["STAGE"]
AUDIO, EXT4, PROFILE = (STAGE[name] for name in ("AUDIO", "EXT4", "PROFILES"))
SOURCE_SHA = "196b12b383e4e1c53cb73f807b039e70a3a63248cb00c26fd7f2f9902ee62f5b"
CIL_SHA = "bb480e5c43e68a5ca09c1378b0f3e710b6dba73be763078085475b6cd416e3d5"
POLICY_SHA = "9c1b2608cb9a4dfc54d41a1e49c5fe3eeefbd0a8d7ab1b5e9fc70435d7db91e6"
COMPANIONS = {
    **CAMERA["COMPANIONS"],
    "vendor": "e6da79d9235e2417fc78a09f398d4e177e2ed76eb60d436a4c16d98d1a9887ad",
    "my_product": "135f38e5a072fe7b3b5e587259aef10dbc0733188a0f664196984f9b24052756",
}
QUEUE = "p3s_audio_queue_tmpfs"
PERMISSIONS = ("read", "write", "map")
RULE = f"(allow bluetooth {QUEUE} (file ({' '.join(PERMISSIONS)})))"


def audit_policy(before, after):
    comparison = subprocess.run(
        [PROJECT / "rc6-policy/compare-property-policy", before, after],
        text=True, capture_output=True, check=False,
    )
    lines = comparison.stdout.splitlines()
    rows = [line.split("\t") for line in lines]
    if (comparison.returncode != 1 or len(rows) != 2 or len(rows[0]) != 8
            or rows[0][:5] != ["AV", "bluetooth", QUEUE, "file", "00000000"]
            or rows[0][6] or set(rows[0][7].split()) != set(PERMISSIONS)
            or rows[1][0] != "SUMMARY" or rows[1][-2:] != ["0", "3"]):
        raise ValueError(f"Unexpected compiled policy delta:\n{comparison.stdout}\n{comparison.stderr}")

    requests = {}
    controls = {}

    def permit(source, target, cls, permission, state):
        label = f"{source}/{target}/{cls}/{permission}"
        role = "object_r" if cls == "file" else "r"
        requests[label] = (
            f"permit\t{label}\tu:r:{source}:s0\tu:{role}:{target}:s0\t{cls}\t{permission}\n"
        )
        controls[label] = state

    for permission in PERMISSIONS:
        permit("bluetooth", QUEUE, "file", permission, ("denied", "allowed"))
        permit("bluetooth", "tmpfs", "file", permission, ("denied", "denied"))
        permit("untrusted_app", QUEUE, "file", permission, ("denied", "denied"))
        for domain in ("hal_audio_default", "audioserver"):
            permit(domain, QUEUE, "file", permission, ("allowed", "allowed"))
    for permission in ("open", "getattr", "create", "execute", "ioctl"):
        permit("bluetooth", QUEUE, "file", permission, ("denied", "denied"))
    permit("bluetooth", "hal_audio_default", "fd", "use", ("allowed", "allowed"))
    for source, target in (("bluetooth", "hal_audio_default"), ("hal_audio_default", "bluetooth")):
        for permission in ("call", "transfer"):
            permit(source, target, "binder", permission, ("allowed", "allowed"))

    requests["audio_queue_transition"] = (
        "transition\taudio_queue_transition\tu:r:hal_audio_default:s0\tu:object_r:tmpfs:s0\tfile\n"
    )
    query = STAGE["FMQ"]["query"]
    old, new = (query(policy, list(requests.values())) for policy in (before, after))
    if any((old[name][0], new[name][0]) != expected for name, expected in controls.items()):
        raise ValueError(f"Unexpected effective policy decisions:\nbefore={old}\nafter={new}")
    transition = ["transition", f"u:object_r:{QUEUE}:s0"]
    if old["audio_queue_transition"] != transition or new["audio_queue_transition"] != transition:
        raise ValueError("The audio HAL queue label transition changed")
    subprocess.run([PROJECT / "policy-release/check-release-policy", after, "--require-enforcing"], check=True)
    return lines, {name: {"before": old[name], "after": new[name]} for name in requests}


def build(source, updater, output):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose a fresh output directory with an existing parent")
    AUDIO["check_digest"](source, SOURCE_SHA)
    pins = [(digest, AUDIO["WORKSPACE"] / path) for digest, path in
            (line.split(maxsplit=1) for line in AUDIO["INPUT_PINS"].read_text().splitlines())]
    if len(pins) != 11 or pins[0][0] != AUDIO["COMPILER_SHA"]:
        raise ValueError("Unexpected strict compiler inputs")
    for digest, path in pins:
        AUDIO["check_digest"](path, digest)
    compiler, inputs = pins[0][1], [path for _, path in pins[1:-1]]
    core, size, _ = EXT4["RC5"]["odm"]
    original = source.read_bytes()
    if len(original) != size:
        raise ValueError("Unexpected installed ODM size")
    run, cat = EXT4["run"], STAGE["cat"]
    h264 = CAMERA["H264"]
    avbtool = STAGE["AVBTOOL"]
    mounts = AUDIO["MOUNTS"]
    common = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))

    with tempfile.TemporaryDirectory(prefix="rc9-a2dp-fmq-", dir=output.parent) as folder:
        scratch = Path(folder)
        staged = scratch / "verified"
        staged.mkdir()
        before, candidate = scratch / "source.ext4", staged / "odm.img"
        before.write_bytes(original[:core])
        tail = original[core:]
        run("e2fsck", "-fn", before)
        avb, builder, salt = EXT4["tail_descriptor"](avbtool, before, tail, "odm")

        source_cil = scratch / "source.cil"
        source_cil.write_bytes(cat(before, "/etc/selinux/odm_sepolicy.cil"))
        AUDIO["check_digest"](source_cil, CIL_SHA)
        baseline = AUDIO["compile_policy"](compiler, inputs, source_cil)
        AUDIO["check_digest"](baseline, POLICY_SHA)
        if cat(before, "/etc/selinux/precompiled_sepolicy") != baseline.read_bytes():
            raise ValueError("The supplied active ODM does not match its strict source compilation")
        cil = scratch / "a2dp.cil"
        cil.write_bytes(source_cil.read_bytes().rstrip(b"\n") + b"\n" + RULE.encode() + b"\n")
        policy = AUDIO["compile_policy"](compiler, inputs, cil)
        delta, decisions = audit_policy(baseline, policy)
        updates = dict(zip(AUDIO["POLICY_FILES"], (cil, policy), strict=True))
        hashes = {name: AUDIO["digest"](path) for name, path in updates.items()}

        candidate.write_bytes(original[:core])
        edits, (changed, free) = EXT4["install"](candidate, before, updates, "odm", scratch, expected_hashes=hashes)
        if not changed or free or EXT4["filesystem_geometry"](before) != EXT4["filesystem_geometry"](candidate):
            raise ValueError("Unexpected ODM filesystem block or geometry change")
        tree = STAGE["audit_tree"](before, candidate, edits, scratch)
        run("e2fsck", "-fn", candidate)
        _, core_after, integrity = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, candidate, "odm", salt)
        if core_after != core or len(integrity) != len(tail):
            raise ValueError("ODM hashtree geometry changed")
        with candidate.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", candidate)
        h264["check_footers"](source, candidate, "odm", core)
        target = AUDIO["digest"](candidate)
        paths = ["/etc/selinux", *(f"/etc/selinux/{name}" for name in updates)]
        permitted = set()
        for image in (source, candidate):
            permitted |= EXT4["metadata_blocks"](image) | EXT4["inode_blocks"](image, paths)

        def guard(old, new):
            return PROFILE["guard"](old, new, size, COMPANIONS, mount_pattern=mounts,
                                    description="RC9 A2DP audio queue",
                                    physical_companions=CAMERA["PHYSICAL_COMPANIONS"])

        common["build_pair"](
            updater, source, candidate, staged, partition="odm", label="a2dp-fmq-odm", mount_pattern=mounts,
            expected_hashes=(SOURCE_SHA, target), image_bytes=size, include_preflight=True, reproducible=True,
            validate_delta=lambda ranges, _, block: h264["verify_ranges"](
                ranges, block, core, size, (changed, permitted)),
            guard_factory=guard, companion_hashes=COMPANIONS,
        )
        receipt = {
            "model": "SM-G998B", "component": "Bluetooth audio queue descriptor access",
            "source_odm_sha256": SOURCE_SHA, "odm_sha256": target, "rollback_odm_sha256": SOURCE_SHA,
            "image_bytes": size, "source_cil_sha256": CIL_SHA, "source_precompiled_policy_sha256": POLICY_SHA,
            "policy_addition_cil": RULE, "compiled_policy_delta": delta, "permission_decisions": decisions,
            "candidate_policy_file_sha256": hashes, "policy_file_edits": edits, "preserved_tree": tree,
            "ext4_changed_blocks": changed, "ext4_changed_free_blocks": free,
            "enforcing_gate_passed": True, "ext4_and_standalone_hashtree_verified": True,
            "handset_execution_verified": False,
        }
        (staged / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
    print(f"Verified RC9 A2DP ODM {target}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "updater", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    build(**vars(parser.parse_args()))
