#!/usr/bin/env python3
"""Stage the exact TrustZone property-read correction in the existing ODM geometry."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
DOMAINS = {b"tzdaemon", b"tztsd"}
PROP = b"vendor_teegris_prop"
ATTRIBUTE = b"p3s_rc6_scoped_types_54"
SOURCE_HASH = "9a54059888a99a96a45cb3dfe145cfa07ac8d73a31cab0d39dd2c1676f2e73a8"


def corrected(source):
    prefix = b"(typeattributeset " + ATTRIBUTE + b" ("
    line, = (row for row in source.splitlines() if row.startswith(prefix))
    members = line[len(prefix):-2].split()
    if len(members) != 63 or not DOMAINS <= set(members):
        raise ValueError("Unexpected scope in the measured property subtraction")
    deny = b"(deny " + ATTRIBUTE + b" " + PROP + b" (file (open read)))"
    if source.splitlines().count(deny) != 1:
        raise ValueError("Expected the exact property-read subtraction once")
    return source.replace(line, prefix + b" ".join(member for member in members if member not in DOMAINS) + b"))", 1)


def verify_delta(policy):
    inputs = PROJECT / "rc6-policy"
    process = subprocess.run([inputs / "compare-property-policy", inputs / "v5-final/policy", policy],
                             capture_output=True, check=False)
    rows = [line.split(b"\t") for line in process.stdout.splitlines() if line.startswith(b"AV\t")]
    expected = {(domain, PROP, b"file", frozenset({b"open", b"read"})) for domain in DOMAINS}
    if (process.returncode != 1 or len(rows) != 2 or any(row[4] != b"00000000" or row[6] for row in rows)
            or {(row[1], row[2], row[3], frozenset(row[7].split())) for row in rows} != expected
            or any(not line.startswith((b"AV\t", b"SUMMARY")) for line in process.stdout.splitlines())):
        raise ValueError(f"Unexpected compiled RC9 policy delta:\n{process.stdout.decode(errors='replace')}")
    return process.stdout


def stage(source, cil, policy, output):
    tools = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
    baseline = PROJECT / "rc6-policy/odm_sepolicy.v5.cil"
    if corrected(baseline.read_bytes()) != cil.read_bytes():
        raise ValueError("The staged CIL differs from the exact property-read correction")
    source_bytes = source.read_bytes()
    if sha256(source_bytes).hexdigest() != SOURCE_HASH:
        raise ValueError("Expected the exact RC8 ODM partition")
    changes = verify_delta(policy)
    run = tools["run"]
    checker = PROJECT / "policy-release/check-release-policy"
    run(checker, policy, "--require-enforcing")
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    size, total, _ = tools["RC5"]["odm"]
    if not output.is_dir() or any((output / name).exists() for name in ("odm.img", "odm.new.dat.br", "odm-receipt.json")):
        raise ValueError("Use an existing directory with unused ODM output names")
    with tempfile.TemporaryDirectory(prefix="rc9-odm-", dir=output) as directory:
        scratch = Path(directory)
        before, image = (scratch / name for name in ("rc8.ext4", "odm.img"))
        before.write_bytes(source_bytes[:size])
        image.write_bytes(source_bytes[:size])
        tail = source_bytes[size:]
        run("e2fsck", "-fn", before)
        avb, builder, salt = tools["tail_descriptor"](avbtool, before, tail, "odm")
        updates = {"odm_sepolicy.cil": cil, "precompiled_sepolicy": policy}
        hashes = {name: sha256(path.read_bytes()).hexdigest() for name, path in updates.items()}
        edits, _ = tools["install"](image, before, updates, "odm", scratch, expected_hashes=hashes)
        if tools["filesystem_geometry"](image) != tools["filesystem_geometry"](before):
            raise ValueError("RC9 changed the measured ODM geometry")
        run("e2fsck", "-fn", image)
        _, fs_bytes, integrity = tools["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "odm", salt)
        if fs_bytes != size or len(integrity) != len(tail):
            raise ValueError("RC9 changed ODM hashtree geometry")
        tail_file = scratch / "odm.tail"
        tail_file.write_bytes(integrity)
        compressed = scratch / "odm.new.dat.br"
        digest, _ = tools["compress_staged"]("odm", image, tail_file, compressed)
        with image.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        if image.stat().st_size != total or sha256(image.read_bytes()).hexdigest() != digest:
            raise ValueError("RC9 ODM image failed final exact readback")
        result = {"source_odm_sha256": SOURCE_HASH, "image_bytes": total, "image_sha256": digest,
                  "data_bytes": compressed.stat().st_size, "data_sha256": sha256(compressed.read_bytes()).hexdigest(),
                  "policy_sha256": hashes["precompiled_sepolicy"], "file_edits": edits,
                  "policy_diff": changes.decode(), "enforcing_gate_passed": True}
        (scratch / "odm-receipt.json").write_text(json.dumps(result, indent=2) + "\n")
        for name in ("odm.img", "odm.new.dat.br", "odm-receipt.json"):
            (scratch / name).rename(output / name)
        print(json.dumps(result, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    parser.add_argument("--source", type=Path)
    parser.add_argument("--policy", type=Path)
    args = parser.parse_args()
    cil = args.output / "odm_sepolicy.cil"
    if args.source and args.policy:
        stage(args.source, cil, args.policy, args.output)
    elif args.source or args.policy:
        parser.error("Pass both the source ODM and compiled policy to stage an image")
    else:
        with cil.open("xb") as stream:
            stream.write(corrected((PROJECT / "rc6-policy/odm_sepolicy.v5.cil").read_bytes()))
