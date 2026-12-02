#!/usr/bin/env python3
"""Bind outstanding p3s VINTF entries to named Samsung stock SELinux contexts."""

import argparse
import json
from pathlib import Path
import re


HIDL = re.compile(r"^([^@]+)@[0-9]+\.[0-9]+::([^/]+)/[^/]+$")
AIDL = re.compile(r"^([^ ]+/[^ ]+) \(@[0-9]+\)$")


def contexts(path):
    names = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        entry = line.partition("#")[0].split()
        if len(entry) >= 2 and entry[1].startswith("u:"):
            names.setdefault(entry[0], set()).add(entry[1])
    return names


def hal_key(instance):
    if match := HIDL.fullmatch(instance):
        return "vendor_hwservice_contexts", "::".join(match.groups())
    if match := AIDL.fullmatch(instance):
        return "vendor_service_contexts", match[1]
    raise ValueError(f"Malformed HAL name: {instance}")


def audit(checker_result, vendor_context_dir):
    tables = {name: contexts(vendor_context_dir / name)
              for name in ("vendor_hwservice_contexts", "vendor_service_contexts")}
    check = checker_result["checks"]["donor-overlay-stock-vendor-kernel"]
    instances = check["undeclared_instances"]
    records = []
    for instance in instances:
        table, key = hal_key(instance)
        records.append({
            "vintf_instance": instance,
            "context_table": table,
            "context_key": key,
            "explicit_contexts": sorted(tables[table].get(key, ())),
        })
    return {
        "scope": "Exact named context entries in stock C2 vendor. This check cannot prove service registration.",
        "instances_with_explicit_context": sum(bool(record["explicit_contexts"]) for record in records),
        "unresolved_vintf_instances": records,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("vintf_check", type=Path)
    parser.add_argument("vendor_context_dir", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    report = audit(json.loads(args.vintf_check.read_bytes()), args.vendor_context_dir)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{report['instances_with_explicit_context']} explicitly labeled HAL instances of "
          f"{len(report['unresolved_vintf_instances'])} outstanding")


if __name__ == "__main__":
    main()
