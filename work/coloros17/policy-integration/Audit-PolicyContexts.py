#!/usr/bin/env python3
"""Check exact policy labels against the libsepol binary-policy API offline."""

import argparse
import json
from pathlib import Path
import re
import subprocess


CONTEXT = re.compile(r"(?:^|\s)(u:[^\s#]+)")


def audit(inventory, checker, policy):
    origins = {}
    for path in sorted(inventory.glob("*/*_contexts")):
        for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
            if line.lstrip().startswith("#"):
                continue
            for context in CONTEXT.findall(line):
                origins.setdefault(context, []).append({"file": path.relative_to(inventory).as_posix(),
                                                        "line": lineno})
    if not origins:
        raise ValueError("No partition context files were available")
    result = subprocess.run([checker, policy], input="\n".join(sorted(origins)) + "\n",
                            check=True, text=True, encoding="utf-8", capture_output=True)
    available = {}
    for line in result.stdout.splitlines():
        valid, context = line.split("\t", 1)
        if valid not in {"0", "1"} or context in available:
            raise ValueError("Unexpected libsepol context result")
        available[context] = valid == "1"
    if available.keys() != origins.keys():
        raise ValueError("Not every input context was validated")
    missing = [
        {"context": context, "sources": origins[context]}
        for context, valid in sorted(available.items()) if not valid
    ]
    return {
        "scope": "Validation of exact full SELinux labels. Runtime allow/deny behavior is separate.",
        "unique_contexts": len(origins),
        "invalid_contexts": missing,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inventory", type=Path)
    parser.add_argument("checker", type=Path)
    parser.add_argument("policy", type=Path)
    parser.add_argument("out", type=Path)
    args = parser.parse_args()
    report = audit(args.inventory, args.checker, args.policy)
    args.out.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"{len(report['invalid_contexts'])} invalid labels of {report['unique_contexts']} exact labels")


if __name__ == "__main__":
    main()
