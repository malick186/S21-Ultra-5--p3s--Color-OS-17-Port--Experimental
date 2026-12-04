#!/usr/bin/env python3
"""Build the experimental Camera2 FMQ ODM and an exact audio/scaler rollback."""

import argparse
from hashlib import sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
AUDIO = runpy.run_path(str(HERE / "build-rc9-audio-odm.py"))
PARTITION = "odm"
LABEL = "p3s_camera_fmq_tmpfs"
CREATOR = "hal_camera_default"
RECEIVER = "cameraserver"
TYPE_CIL = f"(type {LABEL})\n(roletype object_r {LABEL})\n"
RULES = {
    CREATOR: {"read", "write", "getattr", "map", "setattr"},
    RECEIVER: {"read", "write", "map"},
}
CAMERA_CIL = (
    TYPE_CIL + f"(typetransition {CREATOR} tmpfs file {LABEL})\n"
    + "".join(f"(allow {domain} {LABEL} (file ({' '.join(sorted(permissions))})))\n"
              for domain, permissions in RULES.items())
)
APP = "untrusted_app_34"
APP_LEVEL = "s0:c148,c257,c512,c768"
CLIENT_QUEUE = "cameraserver_tmpfs"
CLIENT_ACCESS = {"read", "write", "map"}
CLIENT_CIL = (
    f"(allow {APP} {CLIENT_QUEUE} (file ({' '.join(sorted(CLIENT_ACCESS))})))\n"
    f"(typeattributeset mlstrustedobject ({CLIENT_QUEUE}))\n"
)


def query(policy, requests):
    executable = PROJECT / "policy-release/runtime-audit/query-policy"
    result = subprocess.run([executable, policy], input="".join(requests), text=True,
                            capture_output=True, check=True)
    lines = [line.split("\t") for line in result.stdout.splitlines()]
    if len(lines) != len(requests):
        raise ValueError(f"Incomplete SELinux decisions for {policy}")
    return {line[0]: line[1:] for line in lines}


def audit(control, candidate):
    comparison = subprocess.run([PROJECT / "rc6-policy/compare-property-policy", control, candidate],
                                text=True, capture_output=True, check=False)
    expected = {(domain, LABEL, "file"): perms for domain, perms in RULES.items()}
    actual, summary = {}, []
    for line in comparison.stdout.splitlines():
        fields = line.split("\t")
        if fields[0] == "AV" and len(fields) == 8 and fields[4] == "00000000" and not fields[6]:
            identity = tuple(fields[1:4])
            if identity in actual:
                raise ValueError(f"Duplicate SELinux delta: {line}")
            actual[identity] = set(fields[7].split())
        elif fields[0] == "SUMMARY":
            summary.append(fields[-2:])
        else:
            raise ValueError(f"Unexpected SELinux delta: {line}")
    if comparison.returncode != 1 or actual != expected or summary != [["0", "8"]]:
        raise ValueError(f"Unexpected access changes:\n{comparison.stdout}\n{comparison.stderr}")

    requests = [f"transition\t{domain}\tu:r:{domain}:s0\tu:object_r:tmpfs:s0\tfile\n"
                for domain in (CREATOR, RECEIVER, "mediaserver", "mediaswcodec", "audioserver",
                               "untrusted_app", "surfaceflinger", "system_server")]
    cases = [(domain, LABEL, perm) for domain in (*RULES, "untrusted_app", "mediaserver")
             for perm in ("read", "write", "getattr", "map", "setattr", "create", "open",
                          "execute", "ioctl", "unlink", "relabelfrom", "relabelto")]
    cases += [(CREATOR, "tmpfs", permission) for permission in RULES[CREATOR]]
    cases += [("mediaserver", "audioserver_tmpfs", permission) for permission in AUDIO["AUDIO"][3]]
    for source, target, permission in cases:
        requests.append(f"permit\t{source}/{target}/{permission}\tu:r:{source}:s0\t"
                        f"u:object_r:{target}:s0\tfile\t{permission}\n")
    before, after = (query(policy, requests) for policy in (control, candidate))
    expected_changes = {CREATOR: ["transition", f"u:object_r:{LABEL}:s0"]}
    expected_changes.update({f"{domain}/{LABEL}/{permission}": ["allowed", "0"]
                             for domain, permissions in RULES.items() for permission in permissions})
    differences = {name: value for name, value in after.items() if value != before[name]}
    if differences != expected_changes or before[CREATOR] != ["transition", "u:object_r:tmpfs:s0"]:
        raise ValueError(f"Unexpected effective policy changes: {differences}")
    for permission in AUDIO["AUDIO"][3]:
        if after[f"mediaserver/audioserver_tmpfs/{permission}"][0] != "allowed":
            raise ValueError("The candidate lost the established audio fix")
    subprocess.run([PROJECT / "policy-release/check-release-policy", candidate, "--require-enforcing"], check=True)
    return comparison.stdout.splitlines(), after


def audit_client(baseline, candidate, sources):
    comparison = subprocess.run([PROJECT / "rc6-policy/compare-property-policy", baseline, candidate],
                                capture_output=True, text=True, check=False)
    rows = [line.split("\t") for line in comparison.stdout.splitlines()]
    if (comparison.returncode != 1 or len(rows) != 2 or
            rows[0][:5] != ["AV", APP, CLIENT_QUEUE, "file", "00000000"] or
            rows[0][6] or set(rows[0][7].split()) != CLIENT_ACCESS or
            rows[1][0] != "SUMMARY" or rows[1][-2:] != ["0", "3"]):
        raise ValueError(f"Unexpected app return AV changes:\n{comparison.stdout}\n{comparison.stderr}")

    cil = [path.read_text() for path in sources]
    types = sorted({kind for data in cil for kind in re.findall(r"^\(type (\S+)\)$", data, re.MULTILINE)})
    requests = [f"match\t{kind}\tdomain\t{kind}\n" for kind in types]
    domains = [kind for kind, match in query(baseline, requests).items() if match == ["match"]]
    if APP not in domains or CREATOR not in domains or RECEIVER not in domains:
        raise ValueError("Missing runtime domain in strict camera client inputs")
    requests = [f"match\t{kind}\tappdomain\t{kind}\n" for kind in domains]
    app_domains = {kind for kind, match in query(baseline, requests).items() if match == ["match"]}
    if APP not in app_domains or RECEIVER in app_domains:
        raise ValueError("Camera FMQ label test requires the real native-service and app MLS ranges")
    file_classes = re.findall(r"^\((?:class|common) file \(([^\n()]+)\)\)", cil[0], re.MULTILINE)
    if len(file_classes) != 2:
        raise ValueError("Cannot enumerate every file permission in the platform policy")
    file_permissions = {permission for row in file_classes for permission in row.split()}
    requested = [(domain, level, perm) for domain in domains
                 for level in (("s0", APP_LEVEL) if domain in app_domains else ("s0",))
                 for perm in sorted(file_permissions)]
    requests = [f"permit\t{domain}/{level}/{perm}\tu:r:{domain}:{level}\t"
                f"u:object_r:{CLIENT_QUEUE}:s0\tfile\t{perm}\n" for domain, level, perm in requested]
    requests += [f"match\ttrusted/{kind}\tmlstrustedobject\t{kind}\n" for kind in types]
    requests += [f"permit\tapp-fd\tu:r:{APP}:{APP_LEVEL}\tu:r:{RECEIVER}:s0\tfd\tuse\n",
                 f"transition\tprovider-label\tu:r:{CREATOR}:s0\tu:object_r:tmpfs:s0\tfile\n"]
    for target in (LABEL, "tmpfs"):
        requests += [f"permit\tapp/{target}/{perm}\tu:r:{APP}:{APP_LEVEL}\tu:object_r:{target}:s0\tfile\t{perm}\n"
                     for perm in sorted(CLIENT_ACCESS)]
    old, new = (query(policy, requests) for policy in (baseline, candidate))
    differences = {name: value for name, value in new.items() if old[name] != value}
    expected = {f"{APP}/{level}/{perm}": ["allowed", "0"] for level in ("s0", APP_LEVEL) for perm in CLIENT_ACCESS}
    expected[f"trusted/{CLIENT_QUEUE}"] = ["match"]
    if differences != expected:
        unexpected = {name: value for name, value in differences.items() if expected.get(name) != value}
        missing = {name: value for name, value in expected.items() if differences.get(name) != value}
        raise ValueError(f"Camera client MLS audit found unrelated changes: {unexpected}; missing: {missing}")
    if new["app-fd"][0] != "allowed" or new["provider-label"] != ["transition", f"u:object_r:{LABEL}:s0"]:
        raise ValueError("The camera app descriptor path or prior provider FMQ changed")
    if any(new[f"app/{target}/{perm}"][0] != "denied"
           for target in (LABEL, "tmpfs") for perm in CLIENT_ACCESS):
        raise ValueError("The camera app acquired access to generic tmpfs or HAL-private FMQ")
    subprocess.run([PROJECT / "policy-release/check-release-policy", candidate, "--require-enforcing"], check=True)
    return comparison.stdout.splitlines(), {
        "tested_domains": len(domains), "tested_app_domains": len(app_domains),
        "file_permissions": len(file_permissions), "native_level": "s0",
        "additional_app_level": APP_LEVEL, "checked_effective_decisions": len(requested),
        "checked_trusted_type_memberships": len(types), "changed_decisions": differences,
        "stable_provider_transition": new["provider-label"],
    }


def build(source, source_sha, source_cil_sha, source_policy_sha, updater_archive, output, client_return=False):
    if output.exists() or output.is_symlink() or not output.parent.is_dir():
        raise ValueError("Choose an unused output directory with an existing parent")
    AUDIO["check_digest"](source, source_sha)
    workspace = AUDIO["WORKSPACE"]
    pins = [(digest, workspace / file) for digest, file in
            (line.split(maxsplit=1) for line in AUDIO["INPUT_PINS"].read_text().splitlines())]
    if len(pins) != 11 or pins[0][0] != AUDIO["COMPILER_SHA"]:
        raise ValueError("Unexpected strict compiler pins")
    for digest, file in pins:
        AUDIO["check_digest"](file, digest)
    compiler, inputs = pins[0][1], [path for _, path in pins[1:-1]]
    ext4 = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
    packager = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    run, compile_policy = ext4["run"], AUDIO["compile_policy"]
    original = source.read_bytes()
    core_size, image_size, _ = ext4["RC5"][PARTITION]
    if len(original) != image_size:
        raise ValueError("Unexpected source ODM geometry")

    with tempfile.TemporaryDirectory(prefix="rc9-camera-fmq-", dir=output.parent) as temporary:
        scratch = Path(temporary)
        staged = scratch / "verified"
        staged.mkdir()
        before = scratch / "source.ext4"
        before.write_bytes(original[:core_size])
        tail = original[core_size:]
        run("e2fsck", "-fn", before)
        avb, builder, salt = ext4["tail_descriptor"](avbtool, before, tail, PARTITION)
        baseline = scratch / "baseline.cil"
        baseline.write_bytes(run("debugfs", "-R", "cat /etc/selinux/odm_sepolicy.cil", before).stdout)
        AUDIO["check_digest"](baseline, source_cil_sha)
        on_image = run("debugfs", "-R", "cat /etc/selinux/precompiled_sepolicy", before).stdout
        compiled_base = compile_policy(compiler, inputs, baseline)
        AUDIO["check_digest"](compiled_base, source_policy_sha)
        if sha256(on_image).hexdigest() != source_policy_sha:
            raise ValueError("The source precompiled policy does not match its strict source compilation")

        prefix = baseline.read_bytes().rstrip(b"\n") + b"\n"
        additions = CLIENT_CIL if client_return else CAMERA_CIL
        candidate_cil = scratch / "candidate.cil"
        candidate_cil.write_bytes(prefix + additions.encode())
        candidate = compile_policy(compiler, inputs, candidate_cil)
        if client_return:
            delta, decisions = audit_client(compiled_base, candidate, [*inputs, baseline])
        else:
            control_cil = scratch / "control.cil"
            control_cil.write_bytes(prefix + TYPE_CIL.encode())
            control = compile_policy(compiler, inputs, control_cil)
            delta, decisions = audit(control, candidate)
        updates = dict(zip(AUDIO["POLICY_FILES"], (candidate_cil, candidate), strict=True))
        hashes = {name: AUDIO["digest"](file) for name, file in updates.items()}
        image = staged / "odm.img"
        image.write_bytes(original[:core_size])
        edits, (changed_blocks, free_blocks) = ext4["install"](
            image, before, updates, PARTITION, scratch, expected_hashes=hashes)
        if ext4["filesystem_geometry"](image) != ext4["filesystem_geometry"](before):
            raise ValueError("The trial changed the ODM filesystem geometry")
        run("e2fsck", "-fn", image)
        _, size, integrity = ext4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, PARTITION, salt)
        if size != core_size or len(integrity) != len(tail):
            raise ValueError("The trial changed the ODM hashtree geometry")
        with image.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        trial_sha = AUDIO["digest"](image)

        def validate_delta(ranges, _positions, block):
            changed = sum(max(0, min(high, core_size // block) - low) for low, high in ranges)
            if (block != ext4["BLOCK"] or changed != changed_blocks
                    or not any(high * block > core_size for _, high in ranges)
                    or any(high * block > image_size for _, high in ranges)):
                raise ValueError("The installer does not match the audited ODM block changes")

        packager["build_pair"](
            updater_archive, source, image, staged, partition=PARTITION,
            label="camera-client-fmq-odm-trial" if client_return else "camera-fmq-odm-trial",
            mount_pattern=AUDIO["MOUNTS"], expected_hashes=(source_sha, trial_sha),
            image_bytes=image_size, validate_delta=validate_delta,
            guard_factory=lambda old, new: AUDIO["recovery_guard"](old, new, image_size),
            companion_hashes=AUDIO["COMPANIONS"], include_preflight=True)
        receipt = {
            "model": "SM-G998B", "release_status": "experimental_camera2_binder_diagnostic",
            "source_odm_sha256": source_sha, "odm_sha256": trial_sha, "image_bytes": image_size,
            "rollback_odm_sha256": source_sha, "source_cil_sha256": source_cil_sha,
            "source_precompiled_policy_sha256": source_policy_sha, "policy_additions_cil": additions.splitlines(),
            "strict_compiler_input_sha256": [digest for digest, _ in pins[:-1]],
            "compiled_policy_delta": delta, "permission_decisions": decisions,
            "candidate_policy_file_sha256": hashes, "file_edits": edits, "ext4_changed_blocks": changed_blocks,
            "ext4_changed_free_blocks": free_blocks, "enforcing_gate_passed": True,
            "ext4_and_standalone_hashtree_verified": True, "camera2_preview_verified": False,
        }
        (staged / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
        print(f"Published {output}, experimental ODM SHA-256 {trial_sha}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("source", "updater-archive", "output"):
        parser.add_argument(f"--{option}", required=True, type=Path)
    for option in ("source-sha", "source-cil-sha", "source-policy-sha"):
        parser.add_argument(f"--{option}", required=True)
    parser.add_argument("--client-return", action="store_true")
    build(**vars(parser.parse_args()))
