#!/usr/bin/env python3
"""Port the exact earlier p3s storage guards to the Android 11 vendor export."""

import argparse
import hashlib
import json
from pathlib import Path
import re


GUARDS = (
    (11701, 193, "source", "base_typeattr_312_30_0", ("apexd",), ("search",)),
    (11706, 194, "source", "base_typeattr_537_30_0", ("apexd",), ("read", "write", "open")),
    (11710, 195, "source", "base_typeattr_539_30_0", ("apexd",), ("read", "write", "getattr", "open")),
    (11719, 196, "source", "base_typeattr_540_30_0", ("gsid",), ("find",)),
    (11720, 197, "target", "base_typeattr_541_30_0", ("casefolding_remover", "keystore"), ("call",)),
)
PRNG_GUARDS = (
    (6810, 111, "target", "base_typeattr_248_30_0", ("prng_seeder",), ("connectto",)),
    (11446, 192, "target", "base_typeattr_532_30_0", ("prng_seeder",), ("connectto",)),
)
EARLY_SYSFS_GUARDS = (
    (6950, 160, "source", "base_typeattr_303_30_0", ("apexd", "init"), ("read",)),
    (6950, 162, "source", "base_typeattr_303_30_0", ("apexd",), ("open",)),
    (9136, 168, "target", "sysfs_30_0", ("sysfs_fs_incfs_features",), ("open",)),
    (9136, 2168, "target", "sysfs_30_0", ("sysfs_fs_incfs_features", "sysfs_block"), ("read",)),
)
EARLY_TESTS = (
    "init-incfs-feature-file-open", "init-incfs-feature-file-read",
    "init-sysfs-battery-read", "init-sysfs-block-read",
)
RULE = re.compile(r"^\(neverallow (\w+) (\w+) \((\w+) \(([\w ]+)\)\)\)$")
STOCK_HASH = "783765baec3d4734cd8173d1fccbf407cfa465e5f9048ee63c8c0f29e2615efe"


def sha256(value):
    return hashlib.sha256(value).hexdigest()


def restriction(source, target, object_class, perms):
    return f"(neverallow {source} {target} ({object_class} ({' '.join(perms)})))"


def stage(project, output, include_prng, include_early_sysfs):
    probe = project / "validation/platform-probe/cil"
    original = (probe / "vendor/plat_pub_versioned.cil").read_bytes()
    if sha256(original) != STOCK_HASH:
        raise ValueError("Samsung C2 public policy does not match its verified digest")
    stock = original.decode().splitlines()
    prior = set((project / "policy-integration/prior/vendor/plat_pub_versioned.cil").read_text().splitlines())
    donor = set((probe / "system/plat_sepolicy.cil").read_text().splitlines())
    edits = {}
    scoped_permissions = {}
    new_attributes = []
    receipt = []
    guards = (*GUARDS, *PRNG_GUARDS) if include_prng else GUARDS
    if include_early_sysfs:
        probes = json.loads((project / "policy-release/runtime-audit/priority-gates.json").read_text())["probes"]
        for name in EARLY_TESTS:
            if any(probes[name]["policy_results"][case] != "allowed"
                   for case in ("prior-strict", "coloros-diagnostic")):
                raise ValueError(f"Independent prior and donor policy checks disagree at {name}")
        guards = (*guards, *EARLY_SYSFS_GUARDS)
    for line, reference, axis, previous_type, exceptions, opened in guards:
        source, target, object_class, permissions = RULE.fullmatch(stock[line - 1]).groups()
        old_axis = source if axis == "source" else target
        if old_axis != previous_type or not set(opened) <= set(permissions.split()):
            raise ValueError(f"Original legacy assertion changed at line {line}")

        earlier_guard = f"unica_api30_public_guard_{reference}"
        earlier_formula = f"(typeattributeset {earlier_guard} (and {old_axis} (not ({' '.join(exceptions)}))))"
        earlier_source, earlier_target = (earlier_guard, target) if axis == "source" else (source, earlier_guard)
        if reference == 111:
            earlier_source = "unica_api30_public_guard_110"
            prior_source = f"(typeattributeset {earlier_source} (and {source} (hal_configstore_default vendor_init)))"
            if prior_source not in prior:
                raise ValueError("The prior PRNG source guard differs from the known form")
        if reference == 2168:
            # The prior port retained all init sysfs reads. Preserve only the
            # two needed types that passed the compiled prior and donor probes.
            if restriction(source, target, object_class, ("write",)) not in prior:
                raise ValueError("The prior init sysfs write guard is missing")
        elif earlier_formula not in prior or restriction(earlier_source, earlier_target, object_class, opened) not in prior:
            raise ValueError(f"Original working p3s guard {reference} differs from its known form")

        # Confirm the exact current protected operations. These checks do not
        # add a new allow rule to either input policy.
        donor_target = target.removesuffix("_30_0")
        donor_source = source.removesuffix("_30_0")
        for exception in exceptions:
            expected_source, expected_target = (
                (exception, donor_target) if axis == "source" else (donor_source, exception)
            )
            allow = f"(allow {expected_source} {expected_target} ({object_class} ({' '.join(opened)})))"
            if allow not in donor:
                # The earlier 537 source guard covers a subset of the same apexd file request.
                superset = "(allow apexd vold_metadata_file (file (read write getattr open)))"
                prng_allow = "(allow domain prng_seeder (unix_stream_socket (connectto)))"
                if not ((reference == 194 and superset in donor)
                        or (reference in {111, 192} and prng_allow in donor)
                        or any(reference == guard[1] for guard in EARLY_SYSFS_GUARDS)):
                    raise ValueError(f"Expected active platform allow differs at legacy line {line}")

        new_guard = f"p3s_coloros_storage_guard_{reference}"
        guarded_source, guarded_target = (new_guard, target) if axis == "source" else (source, new_guard)
        scoped = scoped_permissions.setdefault(line, set())
        if scoped.intersection(opened):
            raise ValueError(f"Overlapping migrated restrictions at {line}")
        scoped.update(opened)
        if reference == 111:
            # Preserve the assertion on every other legacy source. Only the
            # proven vendor_init-to-prng_seeder tuple may escape this guard.
            other_sources = f"{new_guard}_other_sources"
            selected_source = f"{new_guard}_vendor_init"
            new_attributes.extend((
                f"(typeattribute {other_sources})",
                f"(typeattributeset {other_sources} (and {source} (not (vendor_init))))",
                f"(typeattribute {selected_source})",
                f"(typeattributeset {selected_source} (and {source} (vendor_init)))",
            ))
            edits.setdefault(line, []).append(restriction(other_sources, target, object_class, opened))
            guarded_source = selected_source
        scoped_assertion = restriction(guarded_source, guarded_target, object_class, opened)
        edits.setdefault(line, []).append(scoped_assertion)
        new_attributes.extend((
            f"(typeattribute {new_guard})",
            earlier_formula.replace(earlier_guard, new_guard, 1),
        ))
        receipt.append({
            "stock_assertion_line": line,
            "prior_p3s_guard": earlier_guard if reference != 2168 else "prior sysfs write-only restriction",
            "narrowed_axis": axis, "exact_platform_types": exceptions, "permissions": opened,
            "original_assertion": stock[line - 1], "scoped_assertion": scoped_assertion,
        })
        if reference == 111:
            receipt[-1]["exact_prng_source"] = "vendor_init"

    for line, modified in edits.items():
        source, target, object_class, permissions = RULE.fullmatch(stock[line - 1]).groups()
        residual = [permission for permission in permissions.split() if permission not in scoped_permissions[line]]
        if residual:
            modified.insert(0, restriction(source, target, object_class, residual))
    changes = [item for number, line in enumerate(stock, 1) for item in edits.get(number, [line])]
    changes.extend(new_attributes)
    updated = ("\n".join(changes) + "\n").encode()
    (output / "plat_pub_versioned.cil").write_bytes(updated)
    result = {
        "scope": "Source-level migration of Android 11 public constraints using exact prior p3s guards.",
        "original_sha256": STOCK_HASH,
        "output_sha256": sha256(updated),
        "new_allow_statements": 0,
        "revised_assertions": receipt,
    }
    (output / "storage-bridge.json").write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--include-prng", action="store_true")
    parser.add_argument("--include-early-sysfs", action="store_true")
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=True)
    stage(args.project, args.output, args.include_prng, args.include_early_sysfs)


if __name__ == "__main__":
    main()
