#!/usr/bin/env python3
"""Confirm exactly which strict compiler inputs changed and record literal diffs."""

import argparse
import difflib
import hashlib
import json
from pathlib import Path
import re


def input_rows(ledger):
    rows = []
    for line in ledger.read_text(encoding="utf-8").splitlines():
        if match := re.fullmatch(r"([a-f0-9]{64})  (.+)", line):
            digest, name = match.groups()
            path = Path(name)
            if hashlib.sha256(path.read_bytes()).hexdigest() != digest:
                raise ValueError(f"Recorded compiler input hash differs for {path.name}")
            rows.append((digest, path))
        else:
            raise ValueError(f"Unexpected compiler input ledger line in {ledger.name}")
    return rows


def features(file):
    return dict(re.findall(r"(?m)^([a-z_]+)=([0-9]+)$", file.read_text(encoding="utf-8")))


def verify(old, new):
    v4 = input_rows(old / "input-sha256.txt")
    v5 = input_rows(new / "input-sha256.txt")
    if len(v4) != len(v5) or len(v4) != 11:
        raise ValueError("The compiler source list has changed shape")
    pairs = list(zip(v4, v5))
    changed = [(before, after) for before, after in pairs if before[0] != after[0]]
    if [tuple(path.name for _, path in pair) for pair in changed] != [
        ("plat_pub_versioned.cil", "plat_pub_versioned.cil"),
        ("v4-precise-deny.cil", "odm_sepolicy.v5.cil"),
    ]:
        raise ValueError("A compiler input outside the reviewed ownership/ODM pair changed")
    relevant_features = features(new / "binary-features.txt")
    if relevant_features != features(old / "binary-features.txt") or relevant_features != {
        "policy_version": "31", "netlink_xperm_capability": "1",
        "nlmsg_avtab_entries": "102", "nlmsg_conditional_avtab_entries": "0",
    }:
        raise ValueError("The policy version or netlink rule inventory changed")
    labels = json.loads((new / "context-audit.json").read_bytes())
    if labels["unique_contexts"] != 2534 or labels["invalid_contexts"]:
        raise ValueError("Expected all 2,534 exact context labels to validate")

    for stem, ((_, before), (_, after)) in zip(("vendor-public", "odm-source"), changed):
        with (new / f"{stem}.diff").open("x", encoding="utf-8") as output:
            output.writelines(difflib.unified_diff(
                before.read_text(encoding="utf-8").splitlines(keepends=True),
                after.read_text(encoding="utf-8").splitlines(keepends=True),
                fromfile=f"v4/{before.name}", tofile=f"v5/{after.name}",
            ))
    data = {
        "changed_inputs": [
            {"prior_filename": before[1].name, "prior_sha256": before[0],
             "current_filename": after[1].name, "current_sha256": after[0]}
            for before, after in changed
        ],
        "unchanged_input_count_including_compiler": len(v4) - len(changed),
        "policy_features": relevant_features,
        "validated_exact_contexts": labels["unique_contexts"],
        "invalid_contexts": 0,
    }
    with (new / "input-diff-proof.json").open("x", encoding="utf-8") as receipt:
        json.dump(data, receipt, indent=2)
        receipt.write("\n")
    print("Two reviewed source inputs changed; compiler, platform assertions, netlink and labels verified")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("v4", type=Path)
    parser.add_argument("v5", type=Path)
    args = parser.parse_args()
    verify(args.v4, args.v5)


if __name__ == "__main__":
    main()
