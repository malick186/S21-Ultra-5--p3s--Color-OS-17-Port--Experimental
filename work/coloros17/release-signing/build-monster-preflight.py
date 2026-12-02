#!/usr/bin/env python3
"""Sign a read-only recovery check of prerequisites for the MonsterROM delta."""

import argparse
import json
import runpy
import subprocess
import tempfile
from pathlib import Path
from zipfile import ZipFile


SIGNING = Path(__file__).resolve().parent
HELPER = "p3s-monster-preflight.sh"
HELPER_PATH = f"/tmp/{HELPER}"
ORANGEFOX_GUARD = '[ "$(getprop ro.orangefox.boot)" = 1 ] || fail "exact owner OrangeFox required"'
TWRP_GUARD = '''[ "$(getprop ro.twrp.version)" = 3.7.1_12-Chiclet_v2 ] || fail "exact owner TWRP required"
    [ "$(getprop ro.orangefox.boot)" != 1 ] || fail "unexpected OrangeFox"'''


def build(updater_path, output, recovery):
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    sha = support["sha"]
    updater = updater_path.read_bytes()
    if sha(updater) != support["UPDATER_SHA"]:
        raise ValueError("Updater does not match the measured p3s updater")
    keys = SIGNING.parent / "owner-signing"
    cert = keys / "package.x509.pem"
    if sha(signing["cert_der"](cert)) != support["OWNER_CERT_SHA"]:
        raise ValueError("Certificate does not match the trusted owner identity")

    control = support["pinned_control"]()
    recovery_sha = support["RECOVERY_SHA"]
    suffix = ""
    if recovery == "twrp":
        bootstrap = SIGNING / "owner-twrp-bootstrap"
        twrp = json.loads((bootstrap / "bootstrap-receipt.json").read_text())
        trust = json.loads((SIGNING / "owner-twrp/owner-recovery-readback.json").read_text())
        recovery_sha = twrp["recovery_sha256"]
        if (sha((bootstrap / "recovery.img").read_bytes()) != recovery_sha
                or trust["owner_certificate_sha256_der"] != support["OWNER_CERT_SHA"]):
            raise ValueError("TWRP image or its OTA certificate differs from the trusted receipt")
        suffix = "-twrp"
    helper = support["recovery_helper"](control, control["boot"], control["boot"], recovery_sha)
    helper, boundary, _ = helper.removeprefix("#!/sbin/sh\n").partition("\n    ;;\nverify)\n")
    if not boundary or helper.count(ORANGEFOX_GUARD) != 1:
        raise ValueError("Unexpected shared preflight helper structure")
    if recovery == "twrp":
        helper = helper.replace(ORANGEFOX_GUARD, TWRP_GUARD)
    helper = helper.replace("p3s BOOT diagnostic", "p3s MonsterROM preflight")
    helper = "#!/sbin/sh\n" + helper + '''
    scratch=$(mktemp -d /tmp/p3s-monster-preflight.XXXXXX) || fail "cannot allocate scratch directory"
    trap 'rm -f "$metadata" "$scratch/primary" "$scratch/backup"; rmdir "$scratch"' EXIT
    compare_pages() {
        dd if="$super_device" of="$scratch/primary" bs=4096 skip="$1" count=1 2>/dev/null || fail "cannot read primary $3"
        dd if="$super_device" of="$scratch/backup" bs=4096 skip="$2" count=1 2>/dev/null || fail "cannot read backup $3"
        cmp -s "$scratch/primary" "$scratch/backup" || fail "primary and backup $3 differ"
    }
    compare_pages 1 2 geometry
    compare_pages 3 35 slot-zero-metadata
    ;;
*) fail "unexpected helper operation" ;;
esac
'''
    subprocess.run(["sh", "-n"], input=helper.encode(), check=True)
    edify = f'''ui_print("Checking MonsterROM baseline for my_manifest");
assert(package_extract_file("{HELPER}", "{HELPER_PATH}"));
run_program("/sbin/sh", "{HELPER_PATH}", "check") == "0" || abort("MonsterROM baseline check failed");
ui_print("P3S_MONSTER_MANIFEST_PREFLIGHT_PASSED");
'''
    manifest = {
        "model": "SM-G998B",
        "bootloader": "G998BXXSJHZC2",
        "recovery": recovery,
        "purpose": "Read-only baseline verification for a future my_manifest install",
        "persistent_write_partitions": [],
        "expected_boot_area_sha256": {**control, "recovery": recovery_sha},
        "checked_logical_layout": support["BASELINE_LAYOUT"],
        "backup_checks": ["geometry page", "slot-zero metadata first page"],
        "logical_payloads_hashed": False,
        "handset_execution_verified": False,
    }
    members = {
        support["UPDATER"]: updater,
        support["EDIFY"]: edify.encode(),
        support["CERTIFICATE"]: cert.read_bytes(),
        HELPER: helper.encode(),
        "p3s-monster-preflight.json": (json.dumps(manifest, indent=2) + "\n").encode(),
    }
    output.mkdir(parents=True, exist_ok=True)
    path = output / f"SM-G998B-Monster-ColorOS-my_manifest-preflight{suffix}-owner-signed.zip"
    receipt = path.with_suffix(".receipt.json")
    if path.exists() or receipt.exists():
        raise FileExistsError(f"Preflight output already exists in {output}")
    with tempfile.TemporaryDirectory(dir=output) as temporary:
        scratch = Path(temporary)
        archive_path = scratch / path.name
        with ZipFile(archive_path, "x") as archive:
            for name, contents in members.items():
                archive.writestr(name, contents)
        signer = signing["sign_zip"](archive_path, keys / "package.pem", cert)
        with ZipFile(archive_path) as archive:
            if archive.testzip() or archive.namelist() != list(members):
                raise ValueError("Unexpected preflight archive contents")
            if any(archive.read(name) != contents for name, contents in members.items()):
                raise ValueError("Preflight archive contents failed readback")
        digest = support["verify_cms"](archive_path, cert, signer, scratch)
        record = {**manifest, "archive": path.name, "archive_sha256": digest,
                  "archive_bytes": archive_path.stat().st_size, "owner_cms_verified": True}
        scratch_receipt = scratch / receipt.name
        scratch_receipt.write_text(json.dumps(record, indent=2) + "\n", encoding="utf-8")
        archive_path.rename(path)
        scratch_receipt.rename(receipt)
    return path


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("updater", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--recovery", choices=("orangefox", "twrp"), default="orangefox")
    args = parser.parse_args()
    print(build(args.updater, args.output, args.recovery))
