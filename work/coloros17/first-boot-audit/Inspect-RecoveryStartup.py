#!/usr/bin/env python3
"""Read device-specific mount and TEE startup declarations from the owner recovery."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy


INTEREST = re.compile(
    r"mount\S*\s.*(?:/vendor|decrypt)|keymaster|keymint|tzdaemon|p3s-tzts|tzts_daemon|teegris"
    r"|mounttodecrypt|twrp.mount_to_decrypt|\s/(?:vendor|data|metadata)\s",
    re.IGNORECASE,
)


def inspect(project):
    owner = project / "release-signing/owner-recovery"
    image = (owner / "owner-recovery.raw.img").read_bytes()
    receipt = json.loads((owner / "owner-recovery-readback.json").read_bytes())
    digest = sha256(image).hexdigest()
    if digest != receipt["raw_samsung_recovery_sha256"]:
        raise ValueError("Owner recovery differs from the verified source")
    helper = runpy.run_path(project / "overlay-build/inspect-p3s-boot-reference.py")
    module = runpy.run_path(project / "release-signing/inspect-recovery-trust.py")
    _, _, cpio = module["section"](image, helper)
    matches = []
    for name, mode, content in helper["entries"](cpio):
        basename = name.rsplit("/", 1)[-1]
        if mode & 0o170000 != 0o100000 or not (name.endswith((".rc", ".sh")) or "fstab" in basename):
            continue
        trigger = ""
        for number, line in enumerate(content.decode("utf-8", errors="replace").splitlines(), 1):
            if line.startswith(("on ", "service ", "import ")):
                trigger = line.strip()
            if line.strip() and not line.lstrip().startswith("#") and (
                basename == "p3s-recovery-crypto.rc" or INTEREST.search(line)
            ):
                matches.append({"member": name, "line": number, "section": trigger, "declaration": line.strip()})
    return {"image_sha256": digest, "scope": "Exact owner recovery ramdisk startup definitions. No running mounts or processes inspected.",
            "matches": matches}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("project", type=Path)
    parser.add_argument("report", type=Path)
    args = parser.parse_args()
    report = inspect(args.project)
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    print(f"Read {len(report['matches'])} relevant declarations from the pinned owner recovery ramdisk")


if __name__ == "__main__":
    main()
