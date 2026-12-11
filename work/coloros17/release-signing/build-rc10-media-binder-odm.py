#!/usr/bin/env python3
"""Build an owner-signed RC10 ODM update for the measured media buffer paths."""

import argparse
import json
from pathlib import Path
import runpy
import subprocess
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
HELPERS = runpy.run_path(str(HERE / "build-rc9-a2dp-fmq-odm.py"))
AUDIO, EXT4, STAGE = (HELPERS[name] for name in ("AUDIO", "EXT4", "STAGE"))
BASELINE = "dca6f5ccc80d413cabf327ecc1c7286b4a989a52b72714058cf0ed958036ea40"
POLICY = "9bc31fecaf8109b3eaa62936816abfa03fca95cdabd9d5f50e14e06658ad381c"
EXTRACTOR = "mediaextractor_tmpfs"
PERMS = ("read", "write", "map")
APP_CONTEXT = "s0:c125,c257,c512,c768"
RULES = {
    ("untrusted_app_34", EXTRACTOR): PERMS,
    ("untrusted_app", EXTRACTOR): PERMS,
    ("untrusted_app", "p3s_swcodec_fmq_tmpfs"): PERMS,
    ("mediaswcodec", "appdomain_tmpfs"): PERMS,
}


def audit(before, after):
    comparator = PROJECT / "rc6-policy/compare-property-policy"
    result = subprocess.run([comparator, before, after], text=True, capture_output=True, check=False)
    changed = {}
    for row in result.stdout.splitlines():
        fields = row.split("\t")
        if fields[0] == "SUMMARY":
            continue
        if fields[0] != "AV" or len(fields) != 8 or fields[3] != "file" or fields[6]:
            raise ValueError(f"Unexpected access-vector change {row}")
        changed[tuple(fields[1:3])] = set(fields[7].split())
    if result.returncode != 1 or any(
        key not in RULES or not permissions <= set(RULES[key]) for key, permissions in changed.items()
    ):
        raise ValueError(f"Unexpected expanded access-vector changes:\n{result.stdout}\n{result.stderr}")

    questions = []
    must_allow = []
    for (src, target), permissions in RULES.items():
        source_level = APP_CONTEXT if src.startswith("untrusted_app") else "s0"
        target_level = APP_CONTEXT if target == "appdomain_tmpfs" else "s0"
        for perm in permissions:
            must_allow.append(len(questions))
            questions.append((f"u:r:{src}:{source_level}", f"u:object_r:{target}:{target_level}", "file", perm))
        for perm in ("execute", "create", "unlink", "relabelto", "open"):
            questions.append((f"u:r:{src}:{source_level}", f"u:object_r:{target}:{target_level}", "file", perm))
    probe = runpy.run_path(str(AUDIO["BASE"] / "stage-app-return.py"))["probe"]
    old, new = (probe(policy, questions) for policy in (before, after))
    if any(right != ("allowed" if index in must_allow else left)
           for index, (left, right) in enumerate(zip(old, new, strict=True))):
        raise ValueError(f"Effective policy check failed: {list(zip(questions, old, new, strict=True))}")
    subprocess.run([PROJECT / "policy-release/check-release-policy", after, "--require-enforcing"], check=True)
    return result.stdout.splitlines()


def build(source, updater, output):
    AUDIO["check_digest"](source, BASELINE)
    pins = [(digest, AUDIO["WORKSPACE"] / path) for digest, path in
            (line.split(maxsplit=1) for line in AUDIO["INPUT_PINS"].read_text().splitlines())]
    if len(pins) != 11 or pins[0][0] != AUDIO["COMPILER_SHA"]:
        raise ValueError("Unexpected policy compiler inputs")
    for digest, path in pins:
        AUDIO["check_digest"](path, digest)
    compiler, inputs = pins[0][1], [path for _, path in pins[1:-1]]
    core, total, _ = EXT4["RC5"]["odm"]
    original = source.read_bytes()
    if len(original) != total:
        raise ValueError("Unexpected ODM geometry")

    output.mkdir(exist_ok=False)
    with tempfile.TemporaryDirectory(prefix="rc10-media-binder-") as folder:
        tmp = Path(folder)
        before, image = tmp / "before.ext4", tmp / "odm.img"
        before.write_bytes(original[:core])
        image.write_bytes(original[:core])
        old_tail = original[core:]
        avb, avb_builder, salt = EXT4["tail_descriptor"](STAGE["AVBTOOL"], before, old_tail, "odm")
        cat = STAGE["cat"]
        baseline_cil = tmp / "baseline.cil"
        baseline_cil.write_bytes(cat(before, "/etc/selinux/odm_sepolicy.cil"))
        before_policy = AUDIO["compile_policy"](compiler, inputs, baseline_cil)
        AUDIO["check_digest"](before_policy, POLICY)
        if before_policy.read_bytes() != cat(before, "/etc/selinux/precompiled_sepolicy"):
            raise ValueError("Compiler does not reproduce installed policy")

        rules = [f"(typeattributeset mlstrustedobject ({EXTRACTOR}))"]
        rules += [f"(allow {src} {target} (file ({' '.join(permissions)})))"
                  for (src, target), permissions in RULES.items()]
        cil = tmp / "candidate.cil"
        cil.write_bytes(baseline_cil.read_bytes().rstrip(b"\n") + b"\n"
                        + ("\n".join(rules) + "\n").encode())
        policy = AUDIO["compile_policy"](compiler, inputs, cil)
        delta = audit(before_policy, policy)
        updates = {"odm_sepolicy.cil": cil, "precompiled_sepolicy": policy}
        edits, _ = EXT4["install"](image, before, updates, "odm", tmp,
                                   expected_hashes={key: AUDIO["digest"](path) for key, path in updates.items()})
        STAGE["audit_tree"](before, image, edits, tmp)
        EXT4["run"]("e2fsck", "-fn", image)
        _, new_core, tail = EXT4["AVB_BUILD"]["make_hashtree_tail"](avb, avb_builder, image, "odm", salt)
        if new_core != core or len(tail) != len(old_tail) or tail[-64:] != old_tail[-64:]:
            raise ValueError("Unexpected ODM AVB geometry")
        candidate = output / "odm.img"
        candidate.write_bytes(image.read_bytes() + tail)
        EXT4["run"]("python3", STAGE["AVBTOOL"], "verify_image", "--image", candidate)
        receipt = {
            "source_sha256": BASELINE,
            "candidate_sha256": AUDIO["digest"](candidate),
            "policy_sha256": AUDIO["digest"](policy),
            "policy_delta": delta,
            "policy_rules": rules,
        }
        (output / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")

    mali = runpy.run_path(str(HERE / "build-rc10-mali-import.py"))
    companions = {key: value for key, value in mali["COMPANIONS"].items() if key != "odm"}
    companions["vendor"] = "8b13b03b5b41f5e08e61c5f3e1d75112bcf59edc2b183101b11b399c68472f99"
    delivery = runpy.run_path(str(HERE / "rc9-native-hardware/package.py"))
    delivery["package"](output, output / "twrp", sources={"odm": source}, baseline={"odm": BASELINE},
                        companions=companions, updater_archive=updater, label="rc10-media-binder", preflight=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "updater", "output"):
        parser.add_argument(name, type=Path)
    build(**vars(parser.parse_args()))
