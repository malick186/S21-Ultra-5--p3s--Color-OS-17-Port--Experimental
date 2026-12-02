#!/usr/bin/env python3
"""Build RC2 from the verified archive's intact logical-payload prefix."""

import argparse
import hashlib
import json
import os
from pathlib import Path
import runpy
import shutil
import subprocess
from zipfile import ZipFile


HERE = Path(__file__).resolve().parent
BUILD = runpy.run_path(str(HERE / "build-signed-package.py"))
LANE = "owner-unlocked-legacy-c2-rc2"
COMPANIONS = {
    "vendor_boot": "556f453c44e8b9982a1765e22221efdcdb75af5a8a0725750d315d0e74a9ac37",
    "dtbo": "76c6f8d13fc143636fad880ac6de7c3ebc1f37c7fe20e999539cfa40f286e35e",
    "vbmeta_system": "5be409f10bace1c3bf68410ae48f9fa3f978750640a44f204d4817c687e7338f",
    "vbmeta": "f111567249c567e73230fedbfc768c3b8398568de9efbb027f72d39b98ac619e",
}


def read_json(path):
    return json.loads(path.read_text(encoding="utf-8-sig"))


def digest_stream(path, prefix=None):
    whole = hashlib.sha256()
    head = hashlib.sha256()
    remaining = prefix or 0
    with path.open("rb") as stream:
        while data := stream.read(1 << 20):
            whole.update(data)
            if remaining:
                head.update(data[:remaining])
                remaining = max(0, remaining - len(data))
    if remaining:
        raise ValueError("The archived logical prefix is truncated")
    return whole.hexdigest(), head.hexdigest()


def layout(infos):
    return {i.filename: (i.header_offset, i.file_size, i.compress_size, i.compress_type, i.CRC) for i in infos}


def normalized_fstab(value):
    return [tuple(part for part in line.split("#", 1)[0].split())
            for line in value.decode().splitlines() if line.split("#", 1)[0].strip()]


def check_boot(path, audit, avbtool):
    project = HERE.parent
    comparisons = runpy.run_path(str(project / "first-boot-audit/Compare-BootContainers.py"))
    reference = runpy.run_path(str(project / "overlay-build/inspect-p3s-boot-reference.py"))
    image = path.read_bytes()
    control = audit["partitions"]["boot"]["booted_control"]
    record = comparisons["read_container"](image, runpy.run_path(str(avbtool)), "boot")
    if (record["key_sha256"] != control["key_sha256"] or record["flags"] != control["flags"]
            or record["rollback_index"] != control["rollback_index"]
            or record["required_libavb"] != control["required_libavb"]
            or record["algorithm_type"] != control["algorithm_type"]
            or not record["authenticated_signature_verified"] or not record["footer"]["signed_raw_hash_verified"]):
        raise ValueError("RC2 boot must retain the prior accepted leaf's AVB signer, policy and valid payload hash")
    kernel_bytes = int.from_bytes(image[8:12], "little")
    expected_kernel = read_json(project / "policy-release/boot-fixtures/boot-fixture-readback.json")["kernel_sha256"]
    if hashlib.sha256(image[4096:4096 + kernel_bytes]).hexdigest() != expected_kernel:
        raise ValueError("The RC2 generic boot image must retain the measured enforcing V4 kernel")
    names = ("fstab.exynos2100", "first_stage_ramdisk/fstab.exynos2100")
    source = (HERE / "owner-rom-avb/vendor_boot.img").read_bytes()
    old_archive = reference["uncompressed"](reference["section"](source))[1]
    new_archive = reference["uncompressed"](reference["section"](image))[1]
    old = {name: data for name, _, data in reference["entries"](old_archive) if name in names}
    new = {name: data for name, _, data in reference["entries"](new_archive) if name in names}
    for name in names:
        expected = old[name].replace(b"avb=vbmeta_system", b"avb=vbmeta")
        if normalized_fstab(new[name]) != normalized_fstab(expected):
            raise ValueError(f"The RC2 generic ramdisk did not retain the exact original mount rules in {name}")


def validate_plan(plan, original_receipt, avbtool):
    if (plan["model"], plan["samsung_build"], plan["avb_flags"]) != ("SM-G998B", "G998BXXSJHZC2", 2):
        raise ValueError("The prior unlocked C2 boot-metadata lane requires the exact target and AVB value")
    audit = read_json(HERE.parent / "first-boot-audit/booted-control-container-delta.json")
    bootstrap = read_json(HERE / "owner-recovery-bootstrap/bootstrap-receipt.json")
    expected = {name: {"bytes": BUILD["PIT_BYTES"][name],
                       "sha256": audit["partitions"][name]["stock_c2"]["partition_sha256"]}
                for name in ("boot", "vendor_boot", "dtbo")}
    expected.update(
        recovery={"bytes": bootstrap["recovery_partition_bytes"], "sha256": bootstrap["recovery_sha256"]},
        vbmeta={"bytes": bootstrap["root_vbmeta_bytes"], "sha256": bootstrap["root_vbmeta_sha256"]},
    )
    if plan["expected_bootstrap"] != expected:
        raise ValueError("The installer must start from exact stock C2 boot/vendor_boot/DTBO and admitted owner recovery")
    old = read_json(HERE / "owner-rom-avb/package-source-plan.json")
    if plan["dynamic_inputs"] != old["dynamic_inputs"]:
        raise ValueError("Every 13-partition logical input must remain exactly the same")
    if set(plan["physical_inputs"]) != set(BUILD["PHYSICAL_ORDER"]):
        raise ValueError("The RC2 installer may replace exactly its five boot partitions")
    records = {}
    for name, chunks in plan["dynamic_inputs"].items():
        previous = original_receipt["partitions"][name]
        if sum(piece["bytes"] for piece in chunks) != previous["bytes"]:
            raise ValueError(f"Logical image size changed for {name}")
        records[name] = previous
    for name in BUILD["PHYSICAL_ORDER"]:
        source = plan["physical_inputs"][name]
        size = BUILD["PIT_BYTES"][name]
        path = Path(source["path"])
        if (size != source["bytes"] or path.stat().st_size != size
                or digest_stream(path)[0] != source["sha256"]):
            raise ValueError(f"The physical {name} differs from its checksum-pinned full PIT image")
        if name in COMPANIONS and source["sha256"] != COMPANIONS[name]:
            raise ValueError(f"The exact prior on-device {name} image must be retained")
        if name == "boot":
            check_boot(path, audit, avbtool)
        records[name] = {"bytes": size, "sha256": source["sha256"]}
    helper = BUILD["device_check"](plan)
    script = BUILD["updater_script"](plan, records, "orange")
    subprocess.run(["sh", "-n"], input=helper, text=True, check=True)
    if ('format(' in script or 'package_extract_file("recovery.img"' in script
            or not 0 <= script.find('"check") == "0"') < script.index("update_dynamic_partitions(")
            or '"705773"' not in script or '"719025"' not in script):
        raise ValueError("Recovery, userdata, or the pre-write and checked-readback sequence changed")
    return records


def inspect_archive(archive_path, receipt):
    expected = {"BUILD-SCOPE.txt", "META-INF/com/android/otacert"}
    expected.update(f"{name}.{suffix}" for name in BUILD["PARTITIONS"]
                    for suffix in ("new.dat.br", "transfer.list", "patch.dat"))
    with ZipFile(archive_path) as archive:
        cutoff = archive.getinfo("boot.img").header_offset
        preserved = [info for info in archive.infolist() if info.header_offset < cutoff]
        if set(layout(preserved)) != expected or len(preserved) != len(expected):
            raise ValueError("The existing ZIP does not have the exact contiguous retained logical prefix")
        manifest = json.loads(archive.read("p3s-image-manifest.json"))
        if manifest["partitions"] != receipt["partitions"] or receipt.get("installer_revision") != 2:
            raise ValueError("The existing archive must be the verified arithmetic-repaired candidate")
        certificate = archive.read("META-INF/com/android/otacert")
    return cutoff, layout(preserved), certificate


def restore(journal_path):
    data = read_json(journal_path)
    archive = Path(data["original_archive"])
    staged = Path(data["staged_archive"])
    tail = Path(data["original_tail"])
    if archive.exists() or not staged.is_file() or digest_stream(tail)[0] != data["original_tail_sha256"]:
        raise ValueError("The repair rollback does not have its original, validated tail")
    with staged.open("r+b") as target, tail.open("rb") as source:
        target.seek(data["cutoff"])
        shutil.copyfileobj(source, target, 1 << 20)
        target.truncate(data["original_archive_bytes"])
        target.flush()
        os.fsync(target.fileno())
    if digest_stream(staged)[0] != data["original_archive_sha256"]:
        raise ValueError("A restored ZIP must reproduce its original whole-file checksum")
    staged.replace(archive)


def generate(staged, cutoff, previous_layout, plan, records, prior, liblp, scratch):
    sizes = {name: records[name]["bytes"] for name in BUILD["PARTITIONS"]}
    with ZipFile(staged, "a", allowZip64=True) as pack:
        preserved = [entry for entry in pack.infolist() if entry.header_offset < cutoff]
        if layout(preserved) != previous_layout:
            raise ValueError("The preserved logical metadata changed before writing")
        pack.filelist = preserved
        pack.NameToInfo = {info.filename: info for info in preserved}
        pack.comment = b""
        pack.start_dir = cutoff
        pack.fp.seek(cutoff)
        for name in BUILD["PHYSICAL_ORDER"]:
            with pack.open(f"{name}.img", "w", force_zip64=True) as member:
                for data in BUILD["chunk_stream"]([plan["physical_inputs"][name]]):
                    member.write(data)
        pack.writestr("AVB-MODE.txt", "Owner-signed recovery archive for unlocked SM-G998B/C2. "
                      "This configuration uses the historically booted C2 metadata with AVB verification disabled. "
                      "The intended kernel SELinux mode is enforcing. ColorOS first boot remains untested.\n")
        BUILD["recovery_entries"](pack, plan, sizes, records, prior, liblp, "orange", scratch)
        pack.writestr("p3s-image-manifest.json", json.dumps({"scope": LANE, "partitions": records}, indent=2) + "\n")
    with ZipFile(staged) as readback:
        if layout([info for info in readback.infolist() if info.header_offset < cutoff]) != previous_layout:
            raise ValueError("A retained logical archive record has changed")
        physical = {name: records[name] for name in BUILD["PHYSICAL_ORDER"]}
        BUILD["readback"](readback, {"dynamic_inputs": {}}, physical)


def apply(archive, receipt, cutoff, previous_layout, certificate_bytes, plan, records, prior, liblp,
          directory, key, cert, original_proof, output, proof_output):
    original = read_json(original_proof)
    old_bytes = archive.stat().st_size
    if (original["archive"] != archive.name or original["archive_bytes"] != old_bytes
            or not original["official_openssl_detached_cms_verified_with_exact_owner_certificate"]
            or certificate_bytes != cert.read_bytes()):
        raise ValueError("The independently checked original archive and signing certificate are required")
    whole, prefix = digest_stream(archive, cutoff)
    if whole != original["archive_sha256"]:
        raise ValueError("The exact original signed archive bytes changed")
    if len({path.stat().st_dev for path in (archive, directory, output.parent, proof_output.parent)}) != 1:
        raise ValueError("Clone-free publication and rollback need one filesystem volume")
    destination_receipt = output.with_suffix(output.suffix + ".receipt.json")
    if output == archive or any(path.exists() for path in (output, destination_receipt, proof_output)):
        raise FileExistsError("RC2 needs unused, separate output and receipt names")
    staged = directory / "rc2-working.zip"
    staged_receipt = staged.with_suffix(staged.suffix + ".receipt.json")
    tail = directory / "original-signed-zip-tail.bin"
    journal = directory / "original-signed-zip-journal.json"
    if any(path.exists() for path in (staged, staged_receipt, tail, journal)):
        raise FileExistsError("An earlier RC2 backup or repair is present in the staging directory")
    with archive.open("rb") as source, tail.open("xb") as target:
        source.seek(cutoff)
        shutil.copyfileobj(source, target, 1 << 20)
        target.flush()
        os.fsync(target.fileno())
    if tail.stat().st_size != old_bytes - cutoff:
        raise ValueError("Cannot verify the original ZIP tail backup")
    with journal.open("x") as log:
        json.dump({"original_archive": str(archive), "original_archive_sha256": whole,
                   "original_archive_bytes": old_bytes, "original_tail": str(tail),
                   "original_tail_sha256": digest_stream(tail)[0], "cutoff": cutoff,
                   "staged_archive": str(staged)}, log, indent=2)
        log.flush()
        os.fsync(log.fileno())
    archive.rename(staged)
    try:
        generate(staged, cutoff, previous_layout, plan, records, prior, liblp, directory)
        if digest_stream(staged, cutoff)[1] != prefix:
            raise ValueError("The exact logical compressed-data prefix changed")
        identity = BUILD["SIGNING"]["sign_zip"](staged, key, cert)
        result = dict(receipt, scope=LANE, installer_revision=3, vbmeta_flags=2, partitions=records, signer=identity,
                      inherited_logical_prefix_sha256=prefix, inherited_archive_sha256=whole)
        staged_receipt.write_text(json.dumps(result, indent=2) + "\n")
        verifier = runpy.run_path(str(HERE / "verify-owner-package.py"))["verify"]
        checked = verifier(staged, cert)
        checked.update(archive=output.name, installer_revision=3, inherited_logical_prefix_sha256=prefix)
        proof_output.write_text(json.dumps(checked, indent=2) + "\n")
        staged_receipt.replace(destination_receipt)
        staged.replace(output)
        print(f"{checked['archive_sha256']}  {output.name}")
    except BaseException:
        if staged.exists():
            restore(journal)
        raise


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("archive", type=Path, nargs="?")
    parser.add_argument("plan", type=Path, nargs="?")
    parser.add_argument("prior", type=Path, nargs="?")
    parser.add_argument("liblp", type=Path, nargs="?")
    parser.add_argument("--apply", nargs=6, metavar=("STAGE", "KEY", "CERT", "OLD_PROOF", "RC2", "NEW_PROOF"), type=Path)
    parser.add_argument("--restore", type=Path)
    args = parser.parse_args()
    if args.restore:
        restore(args.restore)
        return
    if not all((args.archive, args.plan, args.prior, args.liblp)):
        parser.error("The verified original ZIP, candidate plan, historical ZIP and liblp tools are required")
    receipt = read_json(args.archive.with_suffix(args.archive.suffix + ".receipt.json"))
    plan = read_json(args.plan)
    cutoff, old_layout, certificate = inspect_archive(args.archive, receipt)
    records = validate_plan(plan, receipt, args.liblp / "avbtool")
    print(f"Prepared {len(old_layout)} retained prefix members and five boot images. Backup: "
          f"{args.archive.stat().st_size - cutoff} bytes.", flush=True)
    if args.apply:
        apply(args.archive, receipt, cutoff, old_layout, certificate, plan, records, args.prior, args.liblp, *args.apply)


if __name__ == "__main__":
    main()
