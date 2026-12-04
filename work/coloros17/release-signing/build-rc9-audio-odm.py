#!/usr/bin/env python3
"""Build the verified RC9 AudioTrack policy repair and owner-signed TWRP ZIPs."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


PROJECT = Path(__file__).resolve().parents[1]
WORKSPACE = PROJECT.parents[1]
LIVE = WORKSPACE / "outputs/SM-G998B-RC9-reinstall-live"
BASE = LIVE / "odm-fmq-app-return-audit"
BASE_IMAGE = BASE / "odm.img"
BASE_IMAGE_SHA = "ad2bdb923ce59b5c2876508bc68af90c850d4b343ac90e2c86f77c9bc9393e55"
BASE_CIL = BASE / "host-only-mls-probe.cil"
BASE_CIL_SHA = "cf72cb911f1e26cf288585171c9425a0d559922a03008e9ae874c897dc56f284"
BASE_POLICY_SHA = "a0e6170c338db9831ab8229b482bb928f0622aa898ea69ae777e92555446bb93"
INPUT_PINS = BASE / "host-only-mls-compiler/input-sha256.txt"
COMPILER_SHA = "2a1a3640edaf808f88796a5f8103c26817d3cd80dc5abcff3f536a15890c7d11"
LIVE_POLICY = LIVE / "exynos-telephony-twrp/live-sepolicy.bin"
LIVE_POLICY_SHA = "68785ecf4a6b89be1dcef032de59041d1b778e87c2242a13839154173b8b87ca"
RECOVERY = "58a07d68a51eec7403ae10ad199639f3234346b07f227bc2cb29889890354b01"
VENDOR_BOOT = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
COMPANIONS = {
    "system": "af53962e976a5059a75768cf40008021c8a3775fac1baa0c1f8355194fb16cb3",
    "system_ext": "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
}
AUDIO = ("mediaserver", "audioserver_tmpfs", "file", ("read", "write", "getattr", "map"))
POLICY_FILES = ("odm_sepolicy.cil", "precompiled_sepolicy")
MOUNTS = "odm|vendor/odm|system/vendor/odm|system_root/vendor/odm|tmp/odm|mnt/odm"


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def check_digest(path, expected):
    if digest(path) != expected:
        raise ValueError(f"Unexpected SHA-256 for {path}")


def compile_policy(compiler, inputs, candidate):
    output = candidate.with_suffix(".policy")
    subprocess.run([compiler, "-m", "-M", "true", "-G", "-c", "31", "-o", output,
                    "-f", candidate.with_suffix(".contexts"), *inputs, candidate], check=True)
    return output


def audit_policy(compiled_base, candidate, rules):
    # Check all compiled access-vector changes, then verify the effective decisions across the MLS policy.
    compared = subprocess.run([PROJECT / "rc6-policy/compare-property-policy", compiled_base, candidate],
                              capture_output=True, text=True, check=False)
    actual = {}
    summary = []
    for line in compared.stdout.splitlines():
        fields = line.split("\t")
        if fields[0] == "AV" and len(fields) == 8 and not fields[6]:
            identity = tuple(fields[1:4])
            if identity in actual:
                raise ValueError(f"Duplicate compiled policy change: {line}")
            actual[identity] = set(fields[7].split())
        elif fields[0] == "SUMMARY":
            summary.append(fields[-2:])
        else:
            raise ValueError(f"Unexpected compiled policy change: {line}")
    expected = {tuple(rule[:3]): set(rule[3]) for rule in rules}
    if (compared.returncode != 1 or expected != actual
            or summary != [["0", str(sum(len(rights) for rights in expected.values()))]]):
        raise ValueError(f"Unexpected compiled policy diff:\n{compared.stdout}\n{compared.stderr}")

    established = [("mediaserver", "audioserver", "fd", "use")]
    established += [("mediaserver", "audioserver", "memfd_file", permission) for permission in AUDIO[3]]
    grants = [(*rule[:3], permission) for rule in rules for permission in rule[3]]
    controls = [("mediaserver", "audioserver_tmpfs", "file", permission)
                for permission in ("execute", "unlink", "relabelto", "create", "open")]
    controls += [("untrusted_app", "audioserver_tmpfs", "file", permission) for permission in AUDIO[3]]
    controls.append(("hal_camera_default", "hal_camera_default", "memfd_file", "setattr"))
    requests = grants + established + controls
    contexts = []
    for source, target, cls, permission in requests:
        role = "object_r" if cls == "file" else "r"
        contexts.append((f"u:r:{source}:s0", f"u:{role}:{target}:s0", cls, permission))
    probe = runpy.run_path(str(BASE / "stage-app-return.py"))["probe"]
    check_digest(LIVE_POLICY, LIVE_POLICY_SHA)
    live, before, after = (probe(policy, contexts) for policy in (LIVE_POLICY, compiled_base, candidate))
    decisions = []
    for identity, old_live, old, new in zip(requests, live, before, after, strict=True):
        if identity in grants:
            if (old_live, old, new) != ("denied", "denied", "allowed"):
                raise ValueError(f"Expected the exact denied-to-allowed decision for {identity}")
        elif identity in established:
            if (old_live, old, new) != ("allowed", "allowed", "allowed"):
                raise ValueError(f"Existing AudioTrack access changed for {identity}")
        elif old != new:
            raise ValueError(f"Unexpected control decision change for {identity}")
        decisions.append({"check": identity, "live_before": old_live, "compiled_before": old, "compiled_after": new})
    subprocess.run([PROJECT / "policy-release/check-release-policy", candidate, "--require-enforcing"], check=True)
    return compared.stdout, decisions


def recovery_guard(before, after, image_bytes):
    companions = "\n".join(f'    check_hash "${index}" {sha} {name}'
                           for index, (name, sha) in enumerate(COMPANIONS.items(), 3))
    return f'''#!/sbin/sh
set -eu
fail() {{ printf 'RC9 ODM: %s\\n' "$*" >&2; exit 1; }}
check_hash() {{
    test -b "$1" || fail "invalid block device $3"
    measured=$(sha256sum "$1") || fail "cannot hash $3"
    test "${{measured%% *}}" = "$2" || fail "$3 SHA-256 mismatch (${{measured%% *}})"
}}
case "$1" in
check)
    check_hash /dev/block/by-name/recovery {RECOVERY} recovery
    check_hash /dev/block/by-name/vendor_boot {VENDOR_BOOT} vendor_boot
    test -b "$2" || fail "invalid ODM mapper"
    target=$(readlink -f "$2") || fail "cannot resolve ODM mapper"
    identity=$(cat "/sys/class/block/${{target##*/}}/dev") || fail "cannot identify ODM mapper"
    printf '%s\\n' "$identity" | grep -qxE '[0-9]+:[0-9]+' || fail "invalid ODM identity"
    mounts=$(cat /proc/self/mountinfo) || fail "cannot inspect mounts"
    if printf '%s\\n' "$mounts" | grep -qE "^[0-9]+ [0-9]+ $identity | /({MOUNTS})(/| )"; then
        fail "ODM is mounted"
    fi
    test "$(blockdev --getsize64 "$2")" = {image_bytes} || fail "unexpected ODM size"
{companions}
    check_hash "$2" {before} odm
    ;;
verify)
    sync || fail "ODM sync failed"
    check_hash "$2" {after} odm
    ;;
*) exit 1 ;;
esac
'''.encode()


def stage(output, updater_archive):
    if not output.parent.is_dir() or output.exists() or output.is_symlink():
        raise ValueError("Choose an unused output directory with an existing parent")
    rules = [AUDIO]
    label = "audio-cblk-odm"
    pins = [(value, WORKSPACE / filename) for value, filename in
            (row.split(maxsplit=1) for row in INPUT_PINS.read_text().splitlines())]
    if len(pins) != 11 or pins[0][0] != COMPILER_SHA or pins[-1] != (BASE_CIL_SHA, BASE_CIL):
        raise ValueError("Unexpected compiler, ODM CIL, or compiler input count")
    for expected, path in pins:
        check_digest(path, expected)
    compiler = pins[0][1]
    inputs = [path for _, path in pins[1:-1]]
    check_digest(BASE_IMAGE, BASE_IMAGE_SHA)
    original = BASE_IMAGE.read_bytes()
    ext4 = runpy.run_path(str(PROJECT / "rc6-odm/stage-rc6-ext4.py"))
    package = runpy.run_path(str(PROJECT / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
    run = ext4["run"]
    avbtool = PROJECT / "donor-research/aosp-avbtool-native.py"
    core_bytes, image_bytes, _ = ext4["RC5"]["odm"]
    if len(original) != image_bytes:
        raise ValueError("Unexpected baseline ODM geometry")

    with tempfile.TemporaryDirectory(prefix=f"rc9-{label}-", dir=output.parent) as folder:
        scratch = Path(folder)
        staged = scratch / "verified"
        staged.mkdir()
        before = scratch / "base.ext4"
        before.write_bytes(original[:core_bytes])
        tail = original[core_bytes:]
        run("e2fsck", "-fn", before)
        avb, builder, salt = ext4["tail_descriptor"](avbtool, before, tail, "odm")
        baseline = scratch / "baseline.cil"
        baseline.write_bytes(run("debugfs", "-R", "cat /etc/selinux/odm_sepolicy.cil", before).stdout)
        check_digest(baseline, BASE_CIL_SHA)
        compiled_base = compile_policy(compiler, inputs, baseline)
        check_digest(compiled_base, BASE_POLICY_SHA)
        on_image = run("debugfs", "-R", "cat /etc/selinux/precompiled_sepolicy", before).stdout
        if sha256(on_image).hexdigest() != BASE_POLICY_SHA:
            raise ValueError("Reproduced baseline compiled policy differs from the installed one")

        cil = scratch / "candidate.cil"
        additions = "".join(f"\n(allow {src} {dst if src != dst else 'self'} ({cls} ({' '.join(rights)})))\n"
                            for src, dst, cls, rights in rules)
        cil.write_bytes(baseline.read_bytes() + additions.encode())
        candidate = compile_policy(compiler, inputs, cil)
        delta, decisions = audit_policy(compiled_base, candidate, rules)
        updates = dict(zip(POLICY_FILES, (cil, candidate), strict=True))
        hashes = {name: digest(path) for name, path in updates.items()}
        image = staged / "odm.img"
        image.write_bytes(original[:core_bytes])
        edits, (core_changed_blocks, free_blocks) = ext4["install"](
            image, before, updates, "odm", scratch, expected_hashes=hashes)
        if ext4["filesystem_geometry"](image) != ext4["filesystem_geometry"](before):
            raise ValueError("Candidate changed ODM filesystem geometry")
        run("e2fsck", "-fn", image)
        _, size, integrity = ext4["AVB_BUILD"]["make_hashtree_tail"](avb, builder, image, "odm", salt)
        if size != core_bytes or len(integrity) != len(tail):
            raise ValueError("Candidate changed standalone ODM hashtree geometry")
        with image.open("ab") as stream:
            stream.write(integrity)
        run(sys.executable, avbtool, "verify_image", "--image", image)
        if image.stat().st_size != image_bytes:
            raise ValueError("Unexpected ODM image size after hashtree append")
        image_sha = digest(image)

        def validate_delta(ranges, _positions, block):
            changed_core = sum(max(0, min(high, core_bytes // block) - low) for low, high in ranges)
            if (block != ext4["BLOCK"] or changed_core != core_changed_blocks
                    or not any(high * block > core_bytes for _, high in ranges)
                    or any(high * block > image_bytes for _, high in ranges)):
                raise ValueError("Sparse transfer differs from the audited ext4 and hashtree changes")

        package["build_pair"](
            updater_archive, BASE_IMAGE, image, staged, partition="odm", label=label, mount_pattern=MOUNTS,
            expected_hashes=(BASE_IMAGE_SHA, image_sha), image_bytes=image_bytes,
            validate_delta=validate_delta, guard_factory=lambda old, new: recovery_guard(old, new, image_bytes),
            companion_hashes=COMPANIONS, include_preflight=True)
        receipt = {
            "model": "SM-G998B", "image_bytes": image_bytes, "source_odm_sha256": BASE_IMAGE_SHA,
            "odm_sha256": image_sha, "strict_secilc_input_sha256": [sha for sha, _ in pins],
            "source_cil_sha256": BASE_CIL_SHA, "compiled_baseline_policy_sha256": BASE_POLICY_SHA,
            "live_baseline_policy_sha256": LIVE_POLICY_SHA, "verified_candidate_sha256": hashes,
            "required_companion_sha256": {**COMPANIONS, "recovery": RECOVERY, "vendor_boot": VENDOR_BOOT},
            "policy_additions_cil": additions.strip().splitlines(), "compiled_policy_delta": delta.splitlines(),
            "permission_decisions": decisions, "file_edits": edits, "ext4_changed_blocks": core_changed_blocks,
            "ext4_changed_free_blocks": free_blocks, "enforcing_gate_passed": True,
            "ext4_and_standalone_hashtree_verified": True, "handset_install_verified": False,
        }
        (staged / "odm-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        staged.rename(output)
        print(f"Published {output}, ODM SHA-256 {image_sha}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--updater-archive", required=True, type=Path)
    stage(**vars(parser.parse_args()))
