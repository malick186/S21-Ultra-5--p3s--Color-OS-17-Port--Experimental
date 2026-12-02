#!/usr/bin/env python3
"""Bind the enforcing property-area replay to the exact RC5 kernel and RC6 policy."""

import argparse
import hashlib
import json
from pathlib import Path
import re


V4 = "2411de0f3f6e7e394d245e1d7b1d9e1448c09c22b65d0f16266ce59629cbdd85"
KERNEL = "72fa259ddd28fd765149030658fcf644b0bccf622a081c1204496945ae9d190b"
CONTROL = "properties_serial"


def sha(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def inspect(log, policy_sha, tested):
    data = log.read_text(errors="replace")
    recorded_hashes = set(re.findall(r"(?m)^([0-9a-f]{64})  ", data))
    if (not {KERNEL, policy_sha} <= recorded_hashes or "P3S_QEMU_SECOND_STAGE: pid=1" not in data
            or "/proc/self/attr/current=u:r:init:s0" not in data
            or data.count("/sys/fs/selinux/enforce=1") < 4
            or not all(f"/sys/fs/selinux/policy_capabilities/{name}=1" in data
                       for name in ("netlink_xperm", "functionfs_seclabel"))):
        raise ValueError(f"The probe did not run exact enforcing PID1 and the retained kernel in {log.name}")
    passed = re.findall(r"P3S_PROPERTY_PASS type=(\w+)", data)
    failed = re.findall(r"P3S_PROPERTY_FAIL type=(\w+) step=(\S+) errno=(\d+)", data)
    if (len(passed) + len(failed) != len(tested) or set(passed) | {item[0] for item in failed} != tested
            or f"P3S_PROPERTY_SUMMARY tested={len(tested)} failed={len(failed)}" not in data):
        raise ValueError(f"Property coverage is incomplete or repeated in {log.name}")
    return set(passed), failed


def verify(args):
    plan = json.loads(args.plan.read_text(encoding="utf-8-sig"))
    types = {item["type"] for item in plan["affected_property_area_types"]}
    if len(types) != 25 or CONTROL in types:
        raise ValueError("Expected the 25 affected concrete types and a separate control")
    tested = types | {CONTROL}
    new_policy = sha(args.policy)
    old_passed, old_failed = inspect(args.v4_log, V4, tested)
    new_passed, new_failed = inspect(args.v5_log, new_policy, tested)
    if (old_passed != {CONTROL} or set(old_failed) != {(item, "ftruncate", "13") for item in types}
            or new_passed != tested or new_failed or new_policy == V4):
        raise ValueError("The test must reproduce all V4 ftruncate denials and pass all V5 property areas")
    all_types = set(args.all_labels.read_text().splitlines())
    if len(all_types) != 506 or not tested <= all_types:
        raise ValueError("The full property label list is incomplete")
    all_passed, all_failed = inspect(args.all_labels_log, new_policy, all_types)
    if all_passed != all_types or all_failed:
        raise ValueError("The V5 probe did not initialize every active property area")
    proof = {
        "policy_sha256": new_policy,
        "previous_v4_policy_sha256": V4,
        "rc5_padded_kernel_sha256": KERNEL,
        "property_plan_sha256": sha(args.plan),
        "selinux_enforcing": True,
        "property_area_initialized": True,
        "tested_subject": "u:r:init:s0",
        "tested_pid": 1,
        "v4_failure": {"syscall": "ftruncate", "errno": 13, "property_types": sorted(types)},
        "v5_property_types_passed": sorted(new_passed),
        "v5_full_active_property_label_count": len(all_passed) - 1,
        "v5_full_active_property_label_log_sha256": sha(args.all_labels_log),
        "all_active_property_contexts_initialized": True,
        "unchanged_passing_control": CONTROL,
        "v4_log_sha256": sha(args.v4_log),
        "v5_log_sha256": sha(args.v5_log),
        "scope": "ARM64 QEMU replay of file creation, SELinux relabel, ftruncate and shared writable mmap on tmpfs.",
        "handset_boot_verified_for_rc6": False,
    }
    args.output.write_text(json.dumps(proof, indent=2) + "\n", encoding="utf-8")
    print(f"Verified {len(types)} V4 ftruncate denials and all {len(all_types) - 1} active V5 labels with SELinux enforcing.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("plan", "policy", "v4-log", "v5-log", "all-labels", "all-labels-log", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    verify(parser.parse_args())
