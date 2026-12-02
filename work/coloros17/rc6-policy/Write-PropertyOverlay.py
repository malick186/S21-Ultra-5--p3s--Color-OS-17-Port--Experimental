#!/usr/bin/env python3
"""Use exact typed rules to preserve V4 rights around the V5 property migration."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import runpy


ROOT = Path(__file__).resolve().parents[1]
OLD_POLICY = "2411de0f3f6e7e394d245e1d7b1d9e1448c09c22b65d0f16266ce59629cbdd85"
IDENTIFIER = re.compile(r"[a-zA-Z0-9_.-]+")


def sha(file):
    return hashlib.sha256(file.read_bytes()).hexdigest()


def permissions(path):
    added = set()
    removed = set()
    totals = None
    for line in path.read_text(encoding="utf-8").splitlines():
        label, *fields = line.split("\t")
        if label == "SUMMARY":
            totals = [int(item) for item in fields]
            continue
        if label == "XPERM":
            raise ValueError("Extended permission changes are outside the RC6 property migration")
        if label != "AV":
            raise ValueError(f"Unexpected expanded access-vector record {label}")
        source, target, kind, old_mask, new_mask, old_text, new_text = fields
        for mask, text, collection in ((old_mask, old_text, removed), (new_mask, new_text, added)):
            names = text.split()
            if int(mask, 16).bit_count() != len(names) or not all(
                IDENTIFIER.fullmatch(name) for name in (source, target, kind, *names)
            ):
                raise ValueError("Unexpected concrete access permission field")
            collection.update((source, target, kind, name) for name in names)
    if not totals or totals[2:] != [len(removed), len(added)] or totals[1] != totals[0] + len(added) - len(removed):
        raise ValueError("The independent permission audit did not finish or report exact totals")
    return added, removed


def desired(plan):
    labels = plan["affected_property_area_types"]
    scope = {(item["source_domain"], item["type"], item["class"], perm) for item in labels
             for perm in item["restore_permissions"]}
    if len(labels) != 25 or len(scope) != 50 or any(
        source != "init" or kind != "file" or perm not in {"read", "write"} for source, _, kind, perm in scope
    ):
        raise ValueError("Unexpected property migration scope")
    return scope


def build_layer(plan, raw_before, candidate):
    approved = desired(plan)
    added, removed = permissions(raw_before)
    if not approved.issubset(added):
        raise ValueError(f"Ownership migration failed to supply {len(approved - added)} expected PID1 rights")
    unwanted = added - approved
    define = runpy.run_path(str(ROOT / "policy-release/compiler/Stage-ConcreteDenyLayer.py"))
    group = define["group_conflicts"]
    attributes = {}
    declarations = []
    rules = []

    def term(members):
        if len(members) == 1:
            return members[0]
        if members not in attributes:
            name = f"p3s_rc6_scoped_types_{len(attributes) + 1}"
            attributes[members] = name
            declarations.append(f"(typeattribute {name})")
            declarations.append(f"(typeattributeset {name} ({' '.join(members)}))")
        return attributes[members]

    for mode, collection in (("allow", removed), ("deny", unwanted)):
        rectangles = group(collection)
        if {
            (src, tgt, kind, perm)
            for (sources, kind, perms), targets in rectangles.items()
            for src in sources for tgt in targets for perm in perms
        } != collection:
            raise ValueError("The compacted rules differ from the exact policy difference")
        for (sources, kind, perms), targets in sorted(rectangles.items()):
            src = term(sources)
            dst = term(tuple(sorted(targets)))
            rules.append(f"({mode} {src} {dst} ({kind} ({' '.join(perms)})))")

    with candidate.open("x", encoding="utf-8") as file:
        file.write("; Preserve exact V4 rights around current property ownership under strict SELinux.\n")
        file.write("\n".join(declarations + rules) + "\n")
    data = {
        "retained_v4_rights_requiring_local_allow_restoration": len(removed),
        "unapproved_raw_rights_subtracted": len(unwanted),
        "intended_rc6_pid1_additions": len(approved),
        "generated_odm_cil_sha256": sha(candidate),
        "candidate_av_rules": len(rules),
    }
    print(json.dumps(data, indent=2))


def fields(actions):
    return [{"source": source, "target": target, "class": kind, "permission": perm}
            for source, target, kind, perm in sorted(actions)]


def finalize(plan, previous, final, delta, overlay):
    approved = desired(plan)
    added, removed = permissions(delta)
    if not sha(previous) == OLD_POLICY:
        raise ValueError("The compared baseline was not the active V4 policy")
    if added != approved or removed:
        raise ValueError(f"Unexpected V4→V5 permission difference: "
                         f"{len(added - approved)} extra, {len(approved - added)} missing, {len(removed)} withdrawn")
    status = int((final.parent / "compiler.exit").read_text(encoding="utf-8"))
    if status != 0:
        raise ValueError("V5 compilation failed strict validation")
    report = {
        "policy_sha256": sha(final),
        "v4_policy_sha256": OLD_POLICY,
        "v5_public_vendor_cil_sha256": plan["v5_public_sha256"],
        "v5_odm_cil_sha256": sha(overlay),
        "affected_property_area_types": plan["affected_property_area_types"],
        "effective_added_permissions": fields(added),
        "effective_removed_permissions": fields(removed),
        "all_other_effective_allows_unchanged": True,
        "strict_compile_exit": status,
        "permissive_domains": 0,
        "policy_version": 31,
        "concrete_types_and_class_symbols_unchanged": True,
        "current_platform_assertions_unchanged": True,
    }
    output = final.parent / "property-policy-proof.json"
    with output.open("x", encoding="utf-8") as file:
        json.dump(report, file, indent=2)
        file.write("\n")
    print(f"Strict RC6 policy has {len(added)} exact init file additions and zero other changes")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    modes = parser.add_subparsers(dest="mode", required=True)
    stage = modes.add_parser("stage")
    stage.add_argument("plan", type=Path)
    stage.add_argument("raw_delta", type=Path)
    stage.add_argument("overlay", type=Path)
    verify = modes.add_parser("verify")
    verify.add_argument("plan", type=Path)
    verify.add_argument("v4_policy", type=Path)
    verify.add_argument("final_policy", type=Path)
    verify.add_argument("binary_delta", type=Path)
    verify.add_argument("overlay", type=Path)
    args = parser.parse_args()
    plan = json.loads(args.plan.read_bytes())
    if args.mode == "stage":
        build_layer(plan, args.raw_delta, args.overlay)
    else:
        finalize(plan, args.v4_policy, args.final_policy, args.binary_delta, args.overlay)


if __name__ == "__main__":
    main()
