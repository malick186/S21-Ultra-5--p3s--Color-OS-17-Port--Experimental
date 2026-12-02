#!/usr/bin/env python3
"""Pin RC5 property areas and migrate the two exact API-30 ownership conflicts."""

import argparse
from collections import defaultdict
import hashlib
import json
from pathlib import Path
import re
import subprocess


V4_PUBLIC_SHA256 = "1175d4366c524b2572dc110f1eff9a3b2a8e58c7a83dfe5924157d8a8454804f"
FILE_START = {"read", "write"}
LABEL = re.compile(r"u:object_r:([a-zA-Z0-9_.-]+):s0")
PROP_RULE = re.compile(
    r"\(or line (57614|57644) of policy\.conf\) violated by allow init ([a-zA-Z0-9_.-]+):file \{([^}]*)\};$"
)
SCOPE = re.compile(r"(?m)^\(typeattributeset core_property_type (\([^()]+\))\)$")
CORE = re.compile(r"(?<![a-zA-Z0-9_.-])core_property_type(?![a-zA-Z0-9_.-])")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(*command):
    return subprocess.run(command, capture_output=True, check=True).stdout


def contexts(project, checker, out):
    snapshots = project / "policy-integration/exact-contexts"
    fixtures = project / "policy-release/fixtures"
    paths = {
        "system": (fixtures / "system.host-fixture.erofs", "plat_property_contexts", "/system/etc/selinux"),
        "system_ext": (fixtures / "system_ext.host-fixture.erofs", "system_ext_property_contexts", "/etc/selinux"),
        "product": (project / "firmware/donor-eu203/core-images/product.img", "product_property_contexts",
                    "/etc/selinux"),
        "vendor": (fixtures / "vendor.policy-fixture.img", "vendor_property_contexts", "/etc/selinux"),
    }
    sources = {}
    known = defaultdict(list)
    for partition, (image, name, root) in paths.items():
        path = f"{root}/{name}"
        if partition == "vendor":
            actual = read("debugfs", "-R", f"cat {path}", image)
        else:
            actual = read(checker, "--cat", f"--path={path}", image)
        saved = (snapshots / partition / name).read_bytes()
        if actual != saved:
            raise ValueError(f"RC5 active {partition} property contexts differ from prior captured bytes")
        sources[partition] = {"file": name, "sha256": sha(actual)}
        for number, line in enumerate(actual.decode().splitlines(), 1):
            fields = line.partition("#")[0].split()
            if len(fields) > 1 and (match := LABEL.fullmatch(fields[1])):
                known[match[1]].append({"partition": partition, "line": number})
    if "default_prop" not in known:
        raise ValueError("RC5 uses no registered default property area")
    return sources, known


def project_delta(project, checker, out):
    out.mkdir(exist_ok=False)
    sources, known = contexts(project, checker, out)
    compiler = project / "policy-release/compiler"
    trace = (compiler / "resolved-v4/strict.log").read_text(encoding="utf-8")
    scopes = defaultdict(lambda: defaultdict(set))
    for line in trace.splitlines():
        if match := PROP_RULE.search(line):
            identity, label, permissions = match.groups()
            scopes[identity][label].update(permissions.split())
    if set(scopes) != {"57614", "57644"}:
        raise ValueError("Expected the two exact current ColorOS ownership assertions")

    known_domains = {label for terms in scopes.values() for label in terms if label in known}
    core = set(scopes["57644"]) & known_domains
    vendor = set(scopes["57614"]) & known_domains
    if not core or not vendor or core & vendor:
        raise ValueError("Unexpected overlap or absence in the exact property-ownership conflicts")
    affected = []
    for label in sorted(known_domains):
        trace_permissions = scopes["57644"][label] | scopes["57614"][label]
        needed = trace_permissions & FILE_START
        if needed != FILE_START:
            raise ValueError(f"Expected read and write conflicts for property area {label}")
        affected.append({
            "type": label, "source_domain": "init", "class": "file",
            "restore_permissions": sorted(needed),
            "present_in": known[label],
            "blocking_platform_assertion_line": 57644 if label in core else 57614,
        })

    v4_path = project / "policy-release/legacy-bridge-v4/plat_pub_versioned.cil"
    v4 = v4_path.read_bytes()
    if sha(v4) != V4_PUBLIC_SHA256:
        raise ValueError("V4 public legacy policy input does not match its pinned receipt")
    v4_text = v4.decode("utf-8")
    matches = list(SCOPE.finditer(v4_text))
    if len(matches) != 1 or len(CORE.findall(v4_text)) != 5:
        raise ValueError("The V4 version-30 exported core property structure has changed")
    previous = project / "policy-integration/prior/vendor"
    prior_exported = (previous / "plat_pub_versioned.cil").read_text(encoding="utf-8")
    prior_private = (previous / "vendor_sepolicy.cil").read_text(encoding="utf-8")
    prior_core_rule = next(line for line in prior_exported.splitlines()
                           if line.startswith("(typeattributeset core_property_type "))
    if not core.issubset(set(re.findall(r"[a-zA-Z0-9_.-]+", prior_core_rule))):
        raise ValueError("An affected core label lacks an exact earlier p3s ownership migration")
    prior_vendor_terms = defaultdict(set)
    for match in re.finditer(r"(?m)^\(typeattributeset (vendor(?:_public)?_property_type) \(([^()]+)\)\)$",
                             prior_private):
        prior_vendor_terms[match[1]].update(match[2].split())
    if any(not vendor.issubset(prior_vendor_terms[name])
           for name in ("vendor_property_type", "vendor_public_property_type")):
        raise ValueError("An affected vendor label lacks the exact earlier p3s public ownership declaration")
    if any(not any(ref["partition"] == "vendor" for ref in known[label]) for label in vendor):
        raise ValueError("An affected vendor-owned property lacks an actual Samsung vendor declaration")

    compatibility = "p3s_api30_legacy_core_property_type"
    translated = CORE.sub(compatibility, v4_text)
    ownership = (
        "\n; Keep archived API-30 tests scoped to their original core-property membership.\n"
        "; Apply the current dialect only to verified active property area labels.\n"
        f"(typeattributeset core_property_type (and {compatibility} (not ({' '.join(sorted(core))}))))\n"
        f"(typeattributeset vendor_property_type ({' '.join(sorted(vendor))}))\n"
        f"(typeattributeset vendor_public_property_type ({' '.join(sorted(vendor))}))\n"
    )
    output = (translated + ownership).encode("utf-8")
    (out / "plat_pub_versioned.cil").write_bytes(output)
    receipt = {
        "v4_public_sha256": sha(v4),
        "v5_public_sha256": sha(output),
        "classification_keeps_current_platform_assertions_unchanged": True,
        "exact_property_inputs": sources,
        "affected_property_area_types": affected,
        "excluded_from_modern_deprecated_core_attribute": sorted(core),
        "added_to_current_vendor_ownership_attribute": sorted(vendor),
        "archived_legacy_membership_preserved_in": compatibility,
        "startup_operations": ["ftruncate", "mmap shared read/write"],
    }
    (out / "property-plan.json").write_text(json.dumps(receipt, indent=2) + "\n", encoding="utf-8")
    print(f"Planned {len(affected)} actual property area types and {len(affected) * len(FILE_START)} PID1 file rights")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("dump_erofs", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    project_delta(args.project, args.dump_erofs, args.output)


if __name__ == "__main__":
    main()
