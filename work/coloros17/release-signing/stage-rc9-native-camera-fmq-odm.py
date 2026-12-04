#!/usr/bin/env python3
"""Stage the narrow native Camera metadata-queue policy trial."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
FMQ = runpy.run_path(str(HERE / "build-rc9-camera-fmq-odm.py"))
AUDIO = FMQ["AUDIO"]
EXT4 = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
PROFILES = runpy.run_path(str(HERE / "build-rc9-native-camera-profile.py"))
AVBTOOL = PROJECT / "donor-research/aosp-avbtool-native.py"
SOURCE_SHA = "6579959bfd26db6858998f47ec8bead31e14645999ed058933921d42ef3ba072"
CIL_SHA = "93e4dec516c268eab00da14072017e449a5e77583e87924738b8fc6373979373"
POLICY_SHA = "04ab1cc7aac73faa3d38d756c609fd2bafeeb43376cf7dee8c16db5f47745f2e"
UEVENTD_SHA = "8f14ac0328cc518649b9cd21562dbf65300038c24040313c33eb123887a3a039"
APP = "opluscamera_app"
QUEUE = FMQ["CLIENT_QUEUE"]
PERMISSIONS = ("map", "read", "write")
RULE = f"(allow {APP} {QUEUE} (file ({' '.join(PERMISSIONS)})))"
RUN = EXT4["run"]


def cat(image, path):
    return RUN("debugfs", "-R", f"cat {path}", image).stdout


def snapshot(image, paths, scratch, name):
    attrs = EXT4["EXT4"]
    records = {}
    for index, path in enumerate(paths):
        metadata = attrs["stat_metadata"](image, path)
        xattrs = {}
        for attr, size in metadata["xattr_sizes"].items():
            extracted = scratch / f"{name}-{index}-{attr}"
            attrs["read_xattr"](image, path, attr, extracted, size)
            xattrs[attr] = sha256(extracted.read_bytes()).hexdigest()
        records[path] = {
            "content_sha256": sha256(cat(image, path)).hexdigest(),
            "metadata": metadata,
            "xattr_sha256": xattrs,
        }
    return records


def audit_tree(before, after, changed, scratch):
    inventory = PROFILES["SCALER"]["inventory"]
    original, candidate = (inventory(image) for image in (before, after))
    if original.keys() != candidate.keys() or any(
            original[path] != candidate[path] for path in original if path not in changed):
        raise ValueError("An unaudited ODM file or inode changed")
    attrs = EXT4["EXT4"]
    count = 0
    for index, path in enumerate(original):
        listing = [attrs["debugfs"](image, f"ea_list {path}") for image in (before, after)]
        expression = r"(?m)^\s+([\w.]+) \((\d+)\) ="
        old, new = (dict(re.findall(expression, value)) for value in listing)
        if old != new:
            raise ValueError(f"Xattr inventory changed at {path}")
        for attr, size in old.items():
            destinations = [scratch / f"tree-{side}-{index}-{attr}" for side in ("old", "new")]
            for image, destination in zip((before, after), destinations, strict=True):
                attrs["read_xattr"](image, path, attr, destination, size)
            if destinations[0].read_bytes() != destinations[1].read_bytes():
                raise ValueError(f"Xattr {attr} changed at {path}")
            count += 1
    return {"paths_verified": len(original), "xattr_values_verified": count}


def audit_policy(before, after):
    comparison = subprocess.run(
        [PROJECT / "rc6-policy/compare-property-policy", before, after],
        capture_output=True, text=True, check=False,
    )
    lines = comparison.stdout.splitlines()
    rows = [line.split("\t") for line in lines]
    if (comparison.returncode != 1 or len(rows) != 2 or len(rows[0]) != 8
            or rows[0][:5] != ["AV", APP, QUEUE, "file", "00000000"]
            or rows[0][6] or set(rows[0][7].split()) != set(PERMISSIONS)
            or rows[1][0] != "SUMMARY" or rows[1][-2:] != ["0", "3"]):
        raise ValueError(f"Unexpected policy diff:\n{comparison.stdout}\n{comparison.stderr}")

    levels = ("s0", FMQ["APP_LEVEL"])
    cases = [(APP, level, target, permission) for level in levels
             for target in (QUEUE, FMQ["LABEL"], "tmpfs")
             for permission in (*PERMISSIONS, "open", "getattr", "execute", "ioctl")]
    cases.extend((domain, level, QUEUE, permission)
                 for domain, level in ((FMQ["APP"], levels[1]), ("cameraserver", "s0"))
                 for permission in PERMISSIONS)
    requests = [
        f"permit\t{domain}/{level}/{target}/{perm}\tu:r:{domain}:{level}\t"
        f"u:object_r:{target}:s0\tfile\t{perm}\n"
        for domain, level, target, perm in cases
    ]
    requests += [
        f"match\tqueue-trust\tmlstrustedobject\t{QUEUE}\n",
        f"permit\tapp-fd\tu:r:{APP}:s0\tu:r:cameraserver:s0\tfd\tuse\n",
        "transition\tprovider-label\tu:r:hal_camera_default:s0\tu:object_r:tmpfs:s0\tfile\n",
    ]
    old, new = (FMQ["query"](policy, requests) for policy in (before, after))
    expected = {f"{APP}/{level}/{QUEUE}/{perm}" for level in levels for perm in PERMISSIONS}
    changes = {name: {"before": old[name], "after": value}
               for name, value in new.items() if value != old[name]}
    if set(changes) != expected or any(
            old[name][0] != "denied" or new[name] != ["allowed", "0"] for name in expected):
        raise ValueError(f"Unexpected effective policy changes: {changes}")
    if (new["queue-trust"] != ["match"] or new["app-fd"] != ["allowed", "0"]
            or new["provider-label"] != ["transition", f"u:object_r:{FMQ['LABEL']}:s0"]):
        raise ValueError("The policy changed existing queue trust, descriptor use or provider transition")
    if any(new[f"{APP}/{level}/{target}/{perm}"][0] != "denied"
           for level in levels for target in (FMQ["LABEL"], "tmpfs") for perm in PERMISSIONS):
        raise ValueError("Native Camera can access an unrelated queue label")
    subprocess.run([PROJECT / "policy-release/check-release-policy", after, "--require-enforcing"],
                   check=True)
    return lines, changes, len(requests)


def stage(source, output):
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise ValueError("Choose an unused output directory with an existing parent")
    AUDIO["check_digest"](source, SOURCE_SHA)
    pins = [(digest, AUDIO["WORKSPACE"] / file) for digest, file in
            (line.split(maxsplit=1) for line in AUDIO["INPUT_PINS"].read_text().splitlines())]
    if len(pins) != 11 or pins[0][0] != AUDIO["COMPILER_SHA"]:
        raise ValueError("Unexpected strict compiler inputs")
    for digest, file in pins:
        AUDIO["check_digest"](file, digest)
    compiler, inputs = pins[0][1], [file for _, file in pins[1:-1]]
    core_size, image_size, _ = EXT4["RC5"]["odm"]
    original = source.read_bytes()
    if len(original) != image_size:
        raise ValueError("Unexpected source ODM geometry")

    with tempfile.TemporaryDirectory(prefix="rc9-native-camera-fmq-", dir=output.parent) as temp:
        scratch = Path(temp)
        staged = scratch / "verified"
        staged.mkdir()
        before = scratch / "source.ext4"
        before.write_bytes(original[:core_size])
        RUN("e2fsck", "-fn", before)
        tail = original[core_size:]
        avb, builder, salt = EXT4["tail_descriptor"](AVBTOOL, before, tail, "odm")
        configs = ("/etc/ueventd.rc", PROFILES["PROFILE"], *(
            f"{PROFILES['DIRECTORIES'][-1]}/{name}" for name in PROFILES["PHOTO_CONFIGS"]
        ))
        preserved = snapshot(before, configs, scratch, "before")
        if preserved[configs[0]]["content_sha256"] != UEVENTD_SHA:
            raise ValueError("The original codec node configuration changed")
        for path in configs[2:]:
            if preserved[path]["content_sha256"] != PROFILES["PHOTO_CONFIGS"][Path(path).name]:
                raise ValueError(f"The retained native Camera configuration changed at {path}")

        baseline = scratch / "baseline.cil"
        baseline.write_bytes(cat(before, "/etc/selinux/odm_sepolicy.cil"))
        AUDIO["check_digest"](baseline, CIL_SHA)
        compile_policy = AUDIO["compile_policy"]
        baseline_policy = compile_policy(compiler, inputs, baseline)
        AUDIO["check_digest"](baseline_policy, POLICY_SHA)
        if cat(before, "/etc/selinux/precompiled_sepolicy") != baseline_policy.read_bytes():
            raise ValueError("Compiled baseline differs from the source ODM policy")
        candidate_cil = scratch / "candidate.cil"
        cil = baseline.read_bytes()
        candidate_cil.write_bytes(cil + (b"" if cil.endswith(b"\n") else b"\n") + RULE.encode() + b"\n")
        candidate_policy = compile_policy(compiler, inputs, candidate_cil)
        delta, changed_permissions, query_count = audit_policy(baseline_policy, candidate_policy)
        updates = dict(zip(AUDIO["POLICY_FILES"], (candidate_cil, candidate_policy), strict=True))
        hashes = {name: AUDIO["digest"](file) for name, file in updates.items()}

        image = staged / "odm.img"
        image.write_bytes(original[:core_size])
        edits, (changed_blocks, free_blocks) = EXT4["install"](
            image, before, updates, "odm", scratch, expected_hashes=hashes,
        )
        if not changed_blocks or free_blocks:
            raise ValueError(f"Unexpected ext4 block changes: {changed_blocks}, free {free_blocks}")
        if EXT4["filesystem_geometry"](before) != EXT4["filesystem_geometry"](image):
            raise ValueError("ODM filesystem geometry changed")
        if snapshot(image, configs, scratch, "after") != preserved:
            raise ValueError("An unrelated Camera or codec config, file mode or xattr changed")
        tree_audit = audit_tree(before, image, edits, scratch)
        RUN("e2fsck", "-fn", image)
        _, size, integrity = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "odm", salt)
        if size != core_size or len(integrity) != len(tail):
            raise ValueError("ODM hashtree geometry changed")
        with image.open("ab") as stream:
            stream.write(integrity)
        RUN(sys.executable, AVBTOOL, "verify_image", "--image", image)
        if image.stat().st_size != image_size:
            raise ValueError("ODM partition geometry changed")

        result = {
            "model": "SM-G998B",
            "release_status": "experimental_native_camera_metadata_queue",
            "hypothesis": "Existing native Camera domain could not map the cameraserver metadata queue",
            "policy_gap_verified": True,
            "exact_avc_observed": False,
            "handset_install_and_preview_verified": False,
            "source_odm_sha256": SOURCE_SHA,
            "odm_sha256": AUDIO["digest"](image),
            "image_bytes": image_size,
            "source_cil_sha256": CIL_SHA,
            "source_precompiled_policy_sha256": POLICY_SHA,
            "compiler_input_sha256": [digest for digest, _ in pins[:-1]],
            "new_rule_cil": RULE,
            "compiled_delta": delta,
            "effective_queries": query_count,
            "changed_permission_decisions": changed_permissions,
            "candidate_policy_file_sha256": hashes,
            "preserved_config_metadata_and_xattrs": preserved,
            "preserved_tree": tree_audit,
            "policy_file_edits": edits,
            "ext4_changed_blocks": changed_blocks,
            "ext4_changed_free_blocks": free_blocks,
            "enforcing_gate_passed": True,
            "ext4_and_standalone_hashtree_verified": True,
        }
        (staged / "odm-receipt.json").write_text(json.dumps(result, indent=2) + "\n")
        staged.rename(output)
    print(f"Verified native Camera ODM trial image {result['odm_sha256']}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    arguments = parser.parse_args()
    stage(arguments.source, arguments.output)
