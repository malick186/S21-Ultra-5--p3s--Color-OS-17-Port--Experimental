#!/usr/bin/env python3
"""Classify strict SELinux compiler failures without changing the policy inputs."""

import argparse
from collections import Counter
import json
from pathlib import Path
import re


ASSERTION = re.compile(r"^(neverallowx?) check failed at (.+?\.cil):(\d+)(?: from (.+))?$")
ALLOW = re.compile(r"^\s+allow(?:x)? at (.+?\.cil):(\d+)(?: from (.+))?$")
MORE = re.compile(r"^\s+Only first (\d+) of (\d+) matching rules shown")
DIAGNOSTIC = re.compile(r"^(?:Failed to|Error:|Invalid|Unable to|Conflicting|Re-declaration)")


def source(path, line, origin):
    normalized = path.replace("\\", "/")
    for marker in ("/policy-integration/prior/", "/platform-probe/cil/", "/platform-probe/prior-verified/"):
        if marker in normalized:
            normalized = marker.strip("/").split("/")[-1] + "/" + normalized.split(marker, 1)[1]
            break
    else:
        normalized = Path(normalized).name
    result = {"file": normalized, "line": int(line)}
    if origin:
        result["policy_source"] = origin
    return result


def summarize(log):
    assertions = []
    diagnostics = []
    for line in log.splitlines():
        if match := ASSERTION.match(line):
            kind, filename, lineno, origin = match.groups()
            assertions.append({
                "kind": kind, "assertion": source(filename, lineno, origin), "allow_rules": [],
            })
        elif assertions and (match := ALLOW.match(line)):
            assertions[-1]["allow_rules"].append(source(*match.groups()))
        elif assertions and (match := MORE.match(line)):
            assertions[-1]["unlisted_allow_rules"] = int(match[2]) - int(match[1])
        elif DIAGNOSTIC.match(line):
            diagnostics.append(line)

    assertion_sources = Counter(item["assertion"]["file"] for item in assertions)
    allow_sources = Counter(rule["file"] for item in assertions for rule in item["allow_rules"])
    pairs = Counter((item["assertion"]["file"], rule["file"])
                    for item in assertions for rule in item["allow_rules"])
    unique_allows = {(rule["file"], rule["line"])
                     for item in assertions for rule in item["allow_rules"]}
    return {
        "assertion_diagnostics": len(assertions),
        "unique_assertion_locations": len({
            (item["assertion"]["file"], item["assertion"]["line"]) for item in assertions
        }),
        "reported_allow_rule_edges": sum(allow_sources.values()),
        "unique_reported_allow_locations": len(unique_allows),
        "possible_unlisted_allow_rules": sum(item.get("unlisted_allow_rules", 0) for item in assertions),
        "assertions_by_file": dict(assertion_sources),
        "allow_rules_by_file": dict(allow_sources),
        "edges": [
            {"assertion_file": claim, "allow_file": permit, "diagnostic_edges": count}
            for (claim, permit), count in sorted(pairs.items())
        ],
        "compiler_failures": diagnostics,
        "assertions": assertions,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("log", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    results = summarize(args.log.read_text(encoding="utf-8-sig"))
    args.out.write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    print(f"{results['assertion_diagnostics']} assertion diagnostics, "
          f"{results['unique_reported_allow_locations']} distinct allow locations, "
          f"{results['possible_unlisted_allow_rules']} unlisted allow edges")
    for name, count in results["assertions_by_file"].items():
        print(f"{count:4d} {name}")


if __name__ == "__main__":
    main()
