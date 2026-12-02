#!/usr/bin/env python3
"""Sign a guarded my_manifest-only diagnostic install and rollback for owner TWRP."""

import argparse
from ctypes import CDLL, byref, c_size_t, create_string_buffer
import json
import re
import runpy
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


SIGNING = Path(__file__).resolve().parent
HELPER = "/tmp/p3s-monster-manifest-delta.sh"
OPS = "dynamic_partitions_op_list"
DONOR_SHA = "fb5d2252df926d340cede14b625efa0ec52985466a3c302b0a3124b2d57aa519"
PREFLIGHT_SHA = "e0821e9259a20814e0eaed5e16570da53378a81a828581668286b8a635d9333a"


def donor_transfer(source, expected, partition="my_manifest"):
    with ZipFile(source) as archive:
        names = [f"{partition}.{suffix}" for suffix in ("transfer.list", "patch.dat", "new.dat.br")]
        members = {name: archive.read(name) for name in names}
    blocks = len(expected) // 4096
    if len(expected) % 4096 or members[names[0]].splitlines() != [b"4", str(blocks).encode(), b"0", b"0", f"new 2,0,{blocks}".encode()] or members[names[1]]:
        raise ValueError("Donor transfer does not cover the expected new blocks")
    compressed = members[names[2]]
    output = create_string_buffer(len(expected))
    size = c_size_t(len(expected))
    decompress = CDLL("libbrotlidec.so.1").BrotliDecoderDecompress
    if decompress(c_size_t(len(compressed)), compressed, byref(size), output) != 1 or output.raw != expected:
        raise ValueError("Brotli transfer does not decode to the exact donor image")
    return members


def helper_script(original, geometry, baseline, delta, sha, donor_bytes=434176, donor_sha=DONOR_SHA, system_guard=False):
    # The previously executed TWRP preflight provides the same model and full boot-area checks.
    head, boundary, _ = original.partition('    super_device=$(block super ')
    if not boundary or head.count('\ncheck)\n') != 1:
        raise ValueError("Unexpected TWRP preflight helper structure")
    head = head.replace('\ncase "${1:-}" in\ncheck)\n', '\nidentity() {\n')
    head = re.sub(r"\nexpect_bytes\(\) \{.*?\n\}\n", "\n", head, flags=re.S)
    helper = head + '''}
page_hash() {
    result=$(dd if="$super_device" bs=4096 skip="$1" count=1 2>/dev/null | head -c "$2" | sha256sum) ||
        fail "cannot read super metadata"
    [ "${result%% *}" = "$3" ] || fail "super metadata mismatch on page $1"
}
layout() {
    super_device=$(block super 22937600) || exit 1
    device_path=$(readlink -f "/sys/class/block/${super_device##*/}") || fail "cannot locate super queue"
    queue=${device_path%/*}/queue
    [ "$(cat "$queue/minimum_io_size")" = 524288 ] || fail "unexpected minimum I/O size"
    [ "$(cat "$queue/logical_block_size")" = 4096 ] || fail "unexpected logical block size"
    [ "$(cat "$device_path/alignment_offset")" = 0 ] || fail "unexpected alignment offset"
    if grep -Eq ' /(system|system_root|system_ext|vendor|product|odm|my_manifest)(/| )' /proc/self/mountinfo; then
        fail "one or more logical partitions are mounted"
    fi
''' + f'''    page_hash 1 4096 "{sha(geometry)}"
    page_hash 2 4096 "{sha(geometry)}"
    case "$1" in
    baseline)
        page_hash 3 {len(baseline)} "{sha(baseline)}"
        page_hash 35 {len(baseline)} "{sha(baseline)}"
        ;;
    delta)
        page_hash 3 {len(delta)} "{sha(delta)}"
        page_hash 35 {len(delta)} "{sha(delta)}"
        ;;
    *) fail "unexpected layout" ;;
    esac
}}
case "${{1:-}}" in
check)
    identity
    layout "$2"
    ;;
layout) layout "$2" ;;
payload)
    device=$(readlink -f "$2") || fail "cannot resolve donor mapper"
    [ -b "$device" ] || fail "invalid donor mapper"
    [ "$(cat "/sys/class/block/${{device##*/}}/size")" = {donor_bytes // 512} ] || fail "unexpected donor size"
    result=$(dd if="$device" bs=4096 count={donor_bytes // 4096} 2>/dev/null | sha256sum) || fail "cannot read back donor"
    [ "${{result%% *}}" = "{donor_sha}" ] || fail "donor readback hash mismatch"
    ;;
*) fail "unexpected helper operation" ;;
esac
'''
    if system_guard:
        helper = helper.replace("|my_manifest)(/| )", "|my_manifest|my_engineering)(/| )")
        helper = helper.replace("payload)\n", '''system)
    device=$(readlink -f "$2") || fail "cannot resolve System mapper"
    [ -b "$device" ] || fail "invalid System mapper"
    [ "$(cat "/sys/class/block/${device##*/}/size")" = 13091496 ] || fail "unexpected System size"
    result=$(sha256sum "$device") || fail "cannot measure System"
    [ "${result%% *}" = "$3" ] || fail "unexpected System baseline hash"
    ;;
payload)
''')
    return helper


def edify(action, partition="my_manifest", system_hash=None):
    install = action == "install"
    source, target = ("baseline", "delta") if install else ("delta", "baseline")
    ran = lambda op, param, error: f'run_program("/sbin/sh", "{HELPER}", "{op}", {param}) == "0" || abort("{error}");'
    lines = [f'ui_print("MonsterROM {partition} {action}");',
             f'assert(package_extract_file("{Path(HELPER).name}", "{HELPER}"));',
             ran("check", f'"{source}"', "Device or source metadata check failed")]
    if system_hash:
        lines.extend([f'run_program("/sbin/sh", "{HELPER}", "system", map_partition("system"), "{system_hash}") == "0" || abort("System baseline mismatch");',
                      'assert(unmap_partition("system"));'])
    if not install:
        lines.append(f'assert(unmap_partition("{partition}"));')
    lines.extend([f'assert(update_dynamic_partitions(package_extract_file("{OPS}")));',
                  ran("layout", f'"{target}"', "Super metadata readback failed")])
    if install:
        mapper = f'map_partition("{partition}")'
        lines.extend([f'assert(block_image_update({mapper}, package_extract_file("{partition}.transfer.list"), '
                      f'"{partition}.new.dat.br", "{partition}.patch.dat"));',
                      ran("payload", mapper, "Donor readback failed"),
                      f'assert(unmap_partition("{partition}"));'])
    lines.append(f'ui_print("P3S_MONSTER_{partition.removeprefix("my_").upper()}_{action.upper()}_VERIFIED");')
    return "\n".join(lines) + "\n"


def build(results, rc7, engineering=False):
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    sha = support["sha"]
    preflight, = results.glob("*-preflight-twrp-owner-signed.zip")
    if sha(preflight.read_bytes()) != PREFLIGHT_SHA:
        raise ValueError("Expected the exact handset-tested TWRP preflight")
    with ZipFile(preflight) as archive:
        updater = archive.read(support["UPDATER"])
        original_helper = archive.read("p3s-monster-preflight.sh").decode()
        preflight_proof = json.loads(archive.read("p3s-monster-preflight.json"))
    target = results / "engineering-offline" if engineering else results
    guest_log = (target / ("guest-transfer.log" if engineering else "monster-super-updater-guest.log")).read_bytes()
    if b"P3S_MONSTER_SUPER_OK" not in guest_log or b"P3S_GUEST_DONOR_MATCH" not in guest_log:
        raise ValueError("Successful guest transfer and rollback evidence is required")
    keys = SIGNING.parent / "owner-signing"
    cert = keys / "package.x509.pem"
    if sha(signing["cert_der"](cert)) != support["OWNER_CERT_SHA"]:
        raise ValueError("Expected the exact embedded TWRP owner certificate")
    partition = "my_engineering" if engineering else "my_manifest"
    system_hash = None
    if engineering:
        before, after = ((target / filename).read_bytes() for filename in ("before.metadata", "after.metadata"))
        proof = json.loads((target / "engineering-layout.json").read_bytes())
        expected_metadata = (proof["before_metadata_sha256"], proof["after_metadata_sha256"])
        donor_size, donor_sha = 335872, "79f7588dfd694051b97a652b6385ad615b7b2f5609e6dc0c4cdc7f1820bf9132"
        system_hash = "f2adcc3b59965b0578c4a40708bb778f92a0c81a609ed2c9572261bb0c9c483e"
        previous_vendor_boot = preflight_proof["expected_boot_area_sha256"]["vendor_boot"]
        vendor_boot = "d65996bf4dd978174d7600487703bd3305c9943299b1db80345d92cd57e174b3"
        if original_helper.count(previous_vendor_boot) != 1:
            raise ValueError("Unexpected TWRP Vendor BOOT guard")
        original_helper = original_helper.replace(previous_vendor_boot, vendor_boot)
        preflight_proof["expected_boot_area_sha256"]["vendor_boot"] = vendor_boot
    else:
        before = (results / "OFFLINE-baseline.metadata").read_bytes()
        after = (results / "OFFLINE-monster-plus-my_manifest.metadata").read_bytes()
        proof = json.loads((results / "baseline-and-increment.json").read_bytes())
        expected_metadata = (proof["baseline_metadata_sha256"], proof["delta_metadata_sha256"])
        donor_size, donor_sha = 434176, DONOR_SHA
    if (sha(before), sha(after)) != expected_metadata or before[:4096] != after[:4096]:
        raise ValueError("Fixture metadata hashes changed")
    donor = (target / f"{partition}.img").read_bytes()
    if len(donor) != donor_size or sha(donor) != donor_sha:
        raise ValueError("Donor image differs from the verified ColorOS image")
    payload = donor_transfer(rc7, donor, partition)
    helper = helper_script(original_helper, before[:4096], before[4096:], after[4096:], sha,
                           donor_size, donor_sha, engineering).encode()
    subprocess.run(["sh", "-n"], input=helper, check=True)
    outputs = []
    with tempfile.TemporaryDirectory(dir=target) as tmp:
        scratch = Path(tmp)
        for action in ("install", "rollback"):
            install = action == "install"
            name = f"SM-G998B-Monster-ColorOS-{partition}-{action}-twrp-owner-signed.zip"
            metadata = {"action": action, "write_scope": f"super slot-zero metadata and {partition} only",
                        "verified_boot_hashes": preflight_proof["expected_boot_area_sha256"],
                        "guest_log_sha256": sha(guest_log), "donor_sha256": donor_sha,
                        "handset_execution_verified": False}
            if system_hash:
                metadata["expected_system_sha256"] = system_hash
            operations = f"add {partition} group_basic\nresize {partition} {donor_size}\n" if install else f"remove {partition}\n"
            members = {support["UPDATER"]: updater, support["EDIFY"]: edify(action, partition, system_hash).encode(),
                       support["CERTIFICATE"]: cert.read_bytes(), Path(HELPER).name: helper,
                       OPS: operations.encode(),
                       "p3s-monster-manifest-delta.json": (json.dumps(metadata, indent=2) + "\n").encode()}
            if install:
                members.update(payload)
            path = scratch / name
            with ZipFile(path, "x") as archive:
                for member, data in members.items():
                    archive.writestr(member, data)
            signed = signing["sign_zip"](path, keys / "package.pem", cert)
            checksum = support["verify_cms"](path, cert, signed, scratch)
            with ZipFile(path) as archive:
                if archive.testzip() or archive.namelist() != list(members) or any(archive.read(key) != value for key, value in members.items()):
                    raise ValueError("Signed package members failed readback")
            receipt = path.with_suffix(".receipt.json")
            receipt.write_text(json.dumps({**metadata, "archive": name, "archive_sha256": checksum}, indent=2) + "\n", encoding="utf-8")
            outputs.extend((path, receipt))
        if any((target / path.name).exists() for path in outputs):
            raise FileExistsError("Signed package output already exists")
        for path in outputs:
            path.rename(target / path.name)
            print(target / path.name)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("results", type=Path)
    parser.add_argument("rc7", type=Path)
    parser.add_argument("--engineering", action="store_true")
    args = parser.parse_args()
    build(args.results, args.rc7, args.engineering)
