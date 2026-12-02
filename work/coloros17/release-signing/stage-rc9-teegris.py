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
RC9_ODM_HASH = "3f9e7c60f4f547bfb2fffd8d3692ab142b109b51229ff97a07a53650ab579029"
RC9_POLICY_HASH = "06a30fc386077642ebb9eaec19e5d786864c94e1cc33c86ac6544c7b08c34fbe"
SERVICE_CONTEXTS = b"vendor_service_contexts_file"
SERVICE_PERMISSIONS = b"getattr ioctl lock map open read watch watch_reads"
SERVICE_ODM_HASH = "98f5cead65e68b5ac44e871bda83e8f9e3fc359e4a19e18d95bebe48ac2ad5c2"
SERVICE_POLICY_HASH = "226e6cfdb065f567c9012cf722ba67a4ee1e16c3c21b6ceaa4dd926c3e42f17a"
APEX_ODM_HASH = "d9db0a6178cc4e4172d3949c149789ebc0b2a23abb586ef6ea3d3a72a8a87420"
APEX_POLICY_HASH = "461844487a6229d4c8f46d2242a87b0120728c077574e4b30ee1ae5f119cb44f"
SF_SIGNULL = b"(allow dumpstate surfaceflinger (process (signull)))\n"
SF_ODM_HASH = "6279bfcd05608b00606a709f49180ea01e6493006df716af6b5ebb335fa48b86"
SF_POLICY_HASH = "d4c546cafc837f5d494b4d87a35471d5d8298909ff1d27f795196af8f4dd8db0"
AUDIO_QUEUE_TYPE = b"(type p3s_audio_queue_tmpfs)\n(roletype object_r p3s_audio_queue_tmpfs)\n"
AUDIO_QUEUE_RULES = b"""(typetransition hal_audio_default tmpfs file p3s_audio_queue_tmpfs)
(allow hal_audio_default p3s_audio_queue_tmpfs (file (read write getattr map)))
(allow audioserver p3s_audio_queue_tmpfs (file (read write getattr map)))
"""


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


def service_context_fix(source):
    attribute = b"p3s_rc6_scoped_types_108"
    prefix = b"(typeattributeset " + attribute + b" ("
    line, = (row for row in source.splitlines() if row.startswith(prefix))
    members = line[len(prefix):-2].split()
    if members.count(b"servicemanager") != 1:
        raise ValueError("Expected servicemanager in the measured subtraction")
    deny = b"(deny " + attribute + b" " + SERVICE_CONTEXTS + b" (file (" + SERVICE_PERMISSIONS + b")))"
    if source.splitlines().count(deny) != 1:
        raise ValueError("Expected the exact vendor service-context subtraction")
    narrowed = prefix + b" ".join(member for member in members if member != b"servicemanager") + b"))"
    # The old vendor neverallow already exempts its versioned service-context type.
    mapping = b"(typeattributeset vendor_service_contexts_file_30_0 (vendor_service_contexts_file))\n"
    return source.replace(line, narrowed, 1) + mapping


def apex_lookup_fix(source):
    old = b"(typeattributeset p3s_rc6_scoped_types_140 (keystore update_engine))"
    expected = (old, b"(deny p3s_rc6_scoped_types_140 apex_service (service_manager (find)))",
                b"(deny p3s_rc6_scoped_types_140 apexd (binder (call)))")
    if any(source.splitlines().count(line) != 1 for line in expected):
        raise ValueError("Unexpected APEX lookup subtraction")
    return source.replace(old, b"(typeattributeset p3s_rc6_scoped_types_140 (update_engine))", 1)


def apex_legacy_fix(source):
    assertions = (
        (b"(neverallow base_typeattr_184_30_0 apex_service_30_0 (service_manager (find)))",
         b"(typeattributeset base_typeattr_184_30_0 ((and (domain) ((not (apexd_30_0 init_30_0 system_server_30_0))))))"),
        (b"(neverallow base_typeattr_185_30_0 apexd_30_0 (binder (call)))",
         b"(typeattributeset base_typeattr_185_30_0 ((and (domain) ((not (apexd_30_0 init_30_0 servicemanager_30_0 system_server_30_0))))))"),
    )
    lines = source.splitlines()
    for assertion, members in assertions:
        if lines.count(assertion) != 1 or lines.count(members) != 1:
            raise ValueError("Unexpected legacy APEX client assertion")
        source = source.replace(members, members.replace(b"init_30_0 ", b"init_30_0 keystore_30_0 "), 1)
    return source


def verify_delta(policy, previous=None, apex_lookup=False, sf_signull=False, audio_control=None):
    inputs = PROJECT / "rc6-policy"
    baseline = previous if previous is not None else inputs / "v5-final/policy"
    previous_hash = (SF_POLICY_HASH if audio_control else APEX_POLICY_HASH if sf_signull
                     else SERVICE_POLICY_HASH if apex_lookup else RC9_POLICY_HASH)
    if previous is not None and sha256(previous.read_bytes()).hexdigest() != previous_hash:
        raise ValueError("Expected the exact live RC9 precompiled policy")
    process = subprocess.run([inputs / "compare-property-policy", audio_control or baseline, policy],
                             capture_output=True, check=False)
    rows = [line.split(b"\t") for line in process.stdout.splitlines() if line.startswith(b"AV\t")]
    expected = {(domain, PROP, b"file", frozenset({b"open", b"read"})) for domain in DOMAINS}
    delta = {(row[1], row[2], row[3], frozenset(row[7].split())) for row in rows}
    valid = delta == expected and len(rows) == 2
    if audio_control:
        valid = len(rows) == 2 and delta == {
            (domain, b"p3s_audio_queue_tmpfs", b"file", frozenset({b"read", b"write", b"getattr", b"map"}))
            for domain in (b"hal_audio_default", b"audioserver")
        }
    elif sf_signull:
        valid = len(rows) == 1 and delta == {(b"dumpstate", b"surfaceflinger", b"process", frozenset({b"signull"}))}
    elif apex_lookup:
        valid = len(rows) == 2 and delta == {
            (b"keystore", b"apex_service", b"service_manager", frozenset({b"find"})),
            (b"keystore", b"apexd", b"binder", frozenset({b"call"})),
        }
    elif previous is not None:
        valid = len(rows) == 1 and all(
            (domain, target, cls) == (b"servicemanager", SERVICE_CONTEXTS, b"file")
            and {b"open", b"read"} <= permissions <= set(SERVICE_PERMISSIONS.split())
            for domain, target, cls, permissions in delta
        )
    if (process.returncode != 1 or not valid or any(row[4] != b"00000000" or row[6] for row in rows)
            or any(not line.startswith((b"AV\t", b"SUMMARY")) for line in process.stdout.splitlines())):
        raise ValueError(f"Unexpected compiled RC9 policy delta:\n{process.stdout.decode(errors='replace')}")
    if audio_control:
        query = PROJECT / "policy-release/runtime-audit/query-policy"
        cases = (
            b"transition\tqueue\tu:r:hal_audio_default:s0\tu:object_r:tmpfs:s0\tfile\n"
            b"permit\tgeneric\tu:r:hal_audio_default:s0\tu:object_r:tmpfs:s0\tfile\twrite\n"
            b"permit\tconsumer\tu:r:audioserver:s0\tu:r:hal_audio_default:s0\tfd\tuse\n"
        )
        result = subprocess.run([query, policy], input=cases, capture_output=True, check=True).stdout
        expected_queries = (b"queue\ttransition\tu:object_r:p3s_audio_queue_tmpfs:s0",
                            b"generic\tdenied\t1", b"consumer\tallowed\t0")
        if tuple(result.splitlines()) != expected_queries:
            raise ValueError(f"Unexpected audio queue policy decisions: {result!r}")
    return process.stdout


def stage(source, cil, policy, output, previous=None, apex_lookup=False, sf_signull=False, audio_control=None):
    tools = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
    baseline = PROJECT / "rc6-policy/odm_sepolicy.v5.cil"
    expected = corrected(baseline.read_bytes())
    if previous is not None:
        expected = service_context_fix(expected)
    if apex_lookup or sf_signull or audio_control:
        expected = apex_lookup_fix(expected)
    if sf_signull or audio_control:
        expected += SF_SIGNULL
    if audio_control:
        expected += AUDIO_QUEUE_TYPE + AUDIO_QUEUE_RULES
    if expected != cil.read_bytes():
        raise ValueError("The staged CIL differs from the exact selected correction")
    source_bytes = source.read_bytes()
    source_hash = (SF_ODM_HASH if audio_control else APEX_ODM_HASH if sf_signull else SERVICE_ODM_HASH
                   if apex_lookup else RC9_ODM_HASH if previous is not None else SOURCE_HASH)
    if sha256(source_bytes).hexdigest() != source_hash:
        raise ValueError("Expected the exact source ODM partition")
    changes = verify_delta(policy, previous, apex_lookup, sf_signull, audio_control)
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
        result = {"source_odm_sha256": source_hash, "image_bytes": total, "image_sha256": digest,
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
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--service-contexts", type=Path, metavar="RC9_BASELINE_POLICY")
    modes.add_argument("--apex-lookup", type=Path, metavar="RC9_BASELINE_POLICY")
    modes.add_argument("--sf-signull", type=Path, metavar="RC9_BASELINE_POLICY")
    modes.add_argument("--audio-queue", type=Path, metavar="RC9_BASELINE_POLICY")
    parser.add_argument("--audio-control", type=Path, metavar="INERT_TYPE_POLICY")
    args = parser.parse_args()
    cil = args.output / "odm_sepolicy.cil"
    if args.source and args.policy:
        if bool(args.audio_queue) != bool(args.audio_control):
            parser.error("The audio queue image requires its inert-type control policy")
        stage(args.source, cil, args.policy, args.output,
              args.service_contexts or args.apex_lookup or args.sf_signull or args.audio_queue,
              bool(args.apex_lookup), bool(args.sf_signull), args.audio_control)
    elif args.source or args.policy:
        parser.error("Pass both the source ODM and compiled policy to stage an image")
    else:
        source = corrected((PROJECT / "rc6-policy/odm_sepolicy.v5.cil").read_bytes())
        has_apex = args.apex_lookup or args.sf_signull or args.audio_queue
        candidate = service_context_fix(source) if args.service_contexts or has_apex else source
        if has_apex:
            candidate = apex_lookup_fix(candidate)
            public = PROJECT / "rc6-policy/v5-ownership-classified/plat_pub_versioned.cil"
            with (args.output / public.name).open("xb") as stream:
                stream.write(apex_legacy_fix(public.read_bytes()))
        if args.sf_signull or args.audio_queue:
            candidate += SF_SIGNULL
        if args.audio_queue:
            candidate += AUDIO_QUEUE_TYPE
            (args.output / "odm_sepolicy-control.cil").write_bytes(candidate)
            candidate += AUDIO_QUEUE_RULES
        with cil.open("xb") as stream:
            stream.write(candidate)
