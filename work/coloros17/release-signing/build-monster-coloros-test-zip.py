#!/usr/bin/env python3
"""Build the owner-signed, MonsterROM-baseline ColorOS TWRP test installer."""

import argparse
from hashlib import file_digest, sha256
import json
from pathlib import Path
import re
import runpy
import subprocess
import tempfile
from zipfile import ZIP_STORED, ZipFile, ZipInfo


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
NAME = "SM-G998B-Monster-ColorOS-17-RC8-test-owner-signed.zip"
SCOPE = "monster-c2-twrp-coloros-rc8-test"
STAGED_SYSTEM = "4fe0228398165432a84089970a2cbbe363f17c8d88a841d0916254fe3bb28bd0"
STAGED_VENDOR_BOOT = "82bc578c936af45860017c8ddd46aa4e9ec6d6f579820fb6d7ef22ca8bc1454c"
PHYSICAL = ("boot", "vendor_boot", "dtbo", "vbmeta", "vbmeta_system", "recovery")
CHUNK = 8 << 20


def digest(data):
    return sha256(data).hexdigest()


def file_hash(path):
    result = sha256()
    with path.open("rb") as stream:
        while data := stream.read(CHUNK):
            result.update(data)
    return result.hexdigest()


def verify_guest(path):
    log = path.read_text(errors="replace")
    pid, = re.findall(r"^RC7_FIXTURE_OVERLAYS observer_pid=([0-9]+)$", log, re.M)
    if (STAGED_SYSTEM not in log or "RC7_FIXTURE_EXEC shipped init selinux_setup enforcing=1" not in log
            or "permissive=0" not in log or "QEMU_EXIT=124" not in log
            or not re.search(rf"Untracked process \(pid: {pid} .*exited with status 0\b", log)
            or "starting service 'lmkd'" not in log or re.search(r"Service 'lmkd'.*(exited|SIGABRT)", log)
            or "RC7_FIXTURE_SOURCE labeled ro.build.version.sdk_full" in log):
        raise ValueError("The embedded System fix must pass the exact enforcing guest reproduction")


def installer(source, receipt, snapshot, system, vendor_boot, build):
    prefix = build["UPDATE_PATH"]
    helper = source.read(build["DEVICE_CHECK"]).decode()
    script = source.read(prefix + "updater-script").decode()
    manifest = json.loads(source.read("p3s-image-manifest.json"))
    parts = manifest["partitions"]
    logical = set(build["PARTITIONS"])
    if (manifest["scope"] != "owner-unlocked-legacy-c2-rc7" or receipt["partitions"] != parts
            or script.count("assert(block_image_update(") != len(logical) or "format(" in script):
        raise ValueError("Unexpected RC7 source installer")
    outputs = {name: parts[name] for name in logical}
    outputs["system"] = {"bytes": system.stat().st_size, "sha256": STAGED_SYSTEM}
    outputs["vendor_boot"] = {"bytes": vendor_boot.stat().st_size, "sha256": STAGED_VENDOR_BOOT}
    script = script.replace(parts["system"]["sha256"], STAGED_SYSTEM)
    script = script.replace(parts["vendor_boot"]["sha256"], STAGED_VENDOR_BOOT)
    script = script.replace('(getprop("ro.twrp.version") != "" || getprop("ro.orangefox.boot") == "1")',
                            'getprop("ro.twrp.version") == "3.7.1_12-Chiclet_v2"')
    script = script.replace("P3S_OWNER_ROM_RC7_INSTALL_COMPLETE", "P3S_MONSTER_COLOROS_RC8_INSTALL_COMPLETE")
    unwritten = set(PHYSICAL) - {"vendor_boot"}
    lines = [line for line in script.splitlines()
             if not any(f'"/dev/block/by-name/{name}"' in line for name in unwritten)]
    if ("3.7.1_12-Chiclet_v2" not in script or script.count(STAGED_SYSTEM) != 1 or script.count(STAGED_VENDOR_BOOT) != 1
            or set(re.findall(r'package_extract_file\("([a-z_]+)\.img", "/dev/block/by-name/', "\n".join(lines))) != {"vendor_boot"}
            or "P3S_MONSTER_COLOROS_RC8_INSTALL_COMPLETE" not in script):
        raise ValueError("The new updater does not match the planned persistent writes")

    geometry = snapshot["super"]
    with (geometry["file"]).open("rb") as stream:
        pages = {}
        for page in (1, 2, 3, 35):
            stream.seek(page * 4096)
            pages[page] = digest(stream.read(4096))
    if pages[1] != pages[2] or pages[3] != pages[35]:
        raise ValueError("The rollback primary and backup layout pages differ")
    guards = [f'  exact_hash /dev/block/by-name/{name} {snapshot["partitions"][name]["bytes"] // 4096} '
              f'{snapshot["partitions"][name]["sha256"]}' for name in PHYSICAL]
    guards += [f'  page=$(dd if=/dev/block/by-name/super bs=4096 skip={page} count=1 2>/dev/null | sha256sum); '
               f'[ "${{page%% *}}" = {value} ] || fail "MonsterROM super metadata mismatch at page {page}"'
               for page, value in pages.items()]
    helper, count = re.subn(r"(?:^  exact_hash /dev/block/by-name/[^\n]+\n)+", "\n".join(guards) + "\n", helper, flags=re.M)
    if count != 1:
        raise ValueError("Unexpected RC7 recovery guard structure")
    subprocess.run(["sh", "-n"], input=helper.encode(), check=True)
    return outputs, {prefix + "updater-script": ("\n".join(lines) + "\n").encode(),
                     build["DEVICE_CHECK"]: helper.encode(),
                     "p3s-image-manifest.json": (json.dumps({"scope": SCOPE, "partitions": outputs}, indent=2) + "\n").encode()}


def build_zip(args):
    old = runpy.run_path(str(HERE / "stage-rc7-release.py"))
    build = old["BUILD"]
    support = old["R4"]
    cert, key = (PROJECT / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    if digest(support["SIGN"]["cert_der"](cert)) != support["CERT_SHA"]:
        raise ValueError("Expected the certificate already trusted by the owner’s TWRP")
    verify_guest(args.guest_log)
    target = args.output / NAME
    proof = args.output / (NAME + ".receipt.json")
    if target.exists() or proof.exists():
        raise FileExistsError("Output archive or receipt already exists")
    system, vendor_boot = (args.images / name for name in ("system.img", "vendor_boot.img"))
    if (file_hash(system), file_hash(vendor_boot)) != (STAGED_SYSTEM, STAGED_VENDOR_BOOT):
        raise ValueError("The staged image hashes differ from the measured candidate")
    snapshot = json.loads(args.rollback_receipt.read_bytes())
    snapshot["super"]["file"] = args.rollback / "super.img"
    print("Verifying the full MonsterROM rollback image and Vendor BOOT", flush=True)
    if ((snapshot["model"], snapshot["bootloader"], snapshot["android_build"], snapshot["selinux"])
            != ("SM-G998B", "G998BXXSJHZC2", "S942BXXU5CZJJ", "Enforcing")
            or snapshot["userdata_included"] or file_hash(snapshot["super"]["file"]) != snapshot["super"]["sha256"]
            or file_hash(args.rollback / "vendor_boot.img") != snapshot["partitions"]["vendor_boot"]["sha256"]):
        raise ValueError("The exact MonsterROM rollback set is required")
    receipt = json.loads(args.source.with_suffix(".zip.receipt.json").read_bytes())
    published = json.loads(args.source.with_name(old["PROOF"]).read_bytes())
    print("Verifying the source archive with the pinned owner certificate", flush=True)
    source_result = support["VERIFY"](args.source, cert)
    if source_result["archive_sha256"] != published["archive_sha256"]:
        raise ValueError("Expected the measured RC7 archive as the donor payload source")
    with tempfile.TemporaryDirectory(prefix="monster-coloros-rc8-", dir=args.output) as directory:
        scratch = Path(directory)
        compressed = scratch / "system.new.dat.br"
        print("Compressing and independently checking the exact staged System", flush=True)
        with compressed.open("xb") as stream:
            subprocess.run(["brotli", "-q", "1", "-c", str(system)], check=True, stdout=stream)
        observed = sha256()

        def measure(stream):
            while data := stream.read(CHUNK):
                observed.update(data)

        with compressed.open("rb") as stream:
            build["compressed_stream"](iter(lambda: stream.read(CHUNK), b""), ["-d", "-c"], measure)
        if observed.hexdigest() != STAGED_SYSTEM:
            raise ValueError("System compression readback failed")
        staged = scratch / NAME
        expected = {}
        omit = {f"{name}.img" for name in PHYSICAL if name != "vendor_boot"}
        print("Assembling the MonsterROM-targeted TWRP test ZIP", flush=True)
        with ZipFile(args.source) as source, ZipFile(staged, "x", allowZip64=True) as result:
            records, replacements = installer(source, receipt, snapshot, system, vendor_boot, build)
            for name in source.namelist():
                if name in omit:
                    continue
                if name in replacements:
                    data = replacements[name]
                    result.writestr(name, data, ZIP_STORED)
                    expected[name] = digest(data)
                    continue
                override = {"system.new.dat.br": compressed, "vendor_boot.img": vendor_boot}.get(name)
                info = ZipInfo(name)
                info.file_size = override.stat().st_size if override else source.getinfo(name).file_size
                value = sha256()
                with (override.open("rb") if override else source.open(name)) as inp, result.open(info, "w") as out:
                    while data := inp.read(CHUNK):
                        value.update(data)
                        out.write(data)
                expected[name] = value.hexdigest()
        print("Signing the OTA and verifying its CMS envelope and every ZIP member", flush=True)
        signer = support["SIGN"]["sign_zip"](staged, key, cert)
        temporary = scratch / proof.name
        package_receipt = {"model": "SM-G998B", "scope": SCOPE, "partitions": records, "signer": signer,
                           "recovery_installer_included": True, "installer_revision": 9, "vbmeta_flags": 2}
        temporary.write_text(json.dumps(package_receipt, indent=2) + "\n")
        signed = support["VERIFY"](staged, cert)
        with ZipFile(staged) as package:
            if package.namelist() != list(expected):
                raise ValueError("Unexpected archive member list")
            for name, value in expected.items():
                with package.open(name) as stream:
                    if file_digest(stream, "sha256").hexdigest() != value:
                        raise ValueError(f"Archive readback failed for {name}")
        report = {**package_receipt, **signed, "partitions_written": records,
                  "preserved_boot_area_partitions": sorted(set(PHYSICAL) - {"vendor_boot"}),
                  "userdata_written_by_installer": False, "metadata_written_by_installer": False,
                  "enforcing_system_tested_in_vm": True, "handset_boot_verified": False,
                  "rollback_super_sha256": snapshot["super"]["sha256"]}
        temporary.write_text(json.dumps(report, indent=2) + "\n")
        temporary.rename(proof)
        staged.rename(target)
        print(f"{signed['archive_sha256']}  {target}", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("source", "images", "guest-log", "rollback", "rollback-receipt", "output"):
        parser.add_argument(f"--{name}", required=True, type=Path)
    build_zip(parser.parse_args())
