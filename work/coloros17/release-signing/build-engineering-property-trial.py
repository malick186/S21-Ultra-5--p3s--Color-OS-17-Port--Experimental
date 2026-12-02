#!/usr/bin/env python3
"""Build an ODM-only owner-signed engineering version property trial and rollback."""

import argparse
import json
import os
from pathlib import Path
import re
import runpy
import stat
import subprocess
import tarfile
import tempfile
from io import BytesIO
from zipfile import ZipFile


SIGNING = Path(__file__).resolve().parent
PROJECT = SIGNING.parent
ODM_BYTES = 4194304
ODM_SHA = "962ca755af108003f0739687d648e25ed023557a1a27b30b4e7b3979ab10e94a"
SYSTEM_SHA = "a2c4b5ae8bb4644490f401fb15fd4c05c640ad5ca1128e5eda8f5f599cf2210d"
VENDOR_BEFORE = "d65996bf4dd978174d7600487703bd3305c9943299b1db80345d92cd57e174b3"
VENDOR_CURRENT = "dc34c56e880d5ca64cb587afad9ac2c7e84aa34a1730ae6c44cfc5dd584cbe2b"
ENGINEERING_INSTALL_SHA = "81cadf55692238e99d8f4a7f48c215a7e797636ebed4bf945b33499178795afb"
DONOR_FILE_SHA = "884197720820750c44bb691233d1971e39369c4ba6e5e2e84ddae0ab3dfde713"
SOURCE_KEY = "ro.oplus.image.my_engineering.version"
PROPERTY_KEY = "ro.vendor.oplus.image.my_engineering.version"
HELPER = "/tmp/p3s-engineering-property.sh"


def tar_entry(src, name, attrs, payload=None):
    info = src.lstat()
    item = tarfile.TarInfo(name)
    item.type = tarfile.DIRTYPE if payload is None else tarfile.REGTYPE
    item.uid, item.gid = info.st_uid, info.st_gid
    item.mode, item.mtime = stat.S_IMODE(info.st_mode), info.st_mtime
    if name != ".":
        item.pax_headers = {f"SCHILY.xattr.{key}": value.decode() for key, value in attrs(src).items()}
    if payload is not None:
        item.size = len(payload)
    return item


def rebuild(original, output, donor, tools, key, scratch, helpers, sha):
    mounted, attrs, snapshot = (helpers[name] for name in ("mounted", "attrs", "snapshot"))
    with mounted(donor, scratch / "donor") as root:
        prop = (root / "build.prop").read_bytes()
    if sha(prop) != DONOR_FILE_SHA:
        raise ValueError("Engineering donor build.prop changed")
    found = re.findall(rf"^{re.escape(SOURCE_KEY)}=([A-Za-z0-9._-]+)$", prop.decode(), re.M)
    if len(found) != 1:
        raise ValueError("Expected precisely one donor version value")
    value = found[0]
    avb = tools / "avbtool"
    info = subprocess.check_output([avb, "info_image", "--image", original], text=True)
    raw_size = int(re.search(r"^Original image size:\s+(\d+)", info, re.M)[1])
    salt = re.search(r"^\s+Salt:\s+([0-9a-f]+)", info, re.M)[1]
    if raw_size != 524288 or "2597c218aae470a130f61162feaae70afd97f011" not in info:
        raise ValueError("Unexpected baseline ODM AVB layout")
    output.write_bytes(original.read_bytes()[:raw_size])
    relative = Path("etc/build.prop")
    with mounted(original, scratch / "original") as before:
        content = (before / relative).read_bytes()
        if not content.endswith(b"\n") or re.search(rb"^" + re.escape(PROPERTY_KEY.encode()) + rb"=", content, re.M):
            raise ValueError("The ODM version alias already exists or build.prop formatting changed")
        updated = content + f"{PROPERTY_KEY}={value}\n".encode()
        update = scratch / "property.tar"
        with tarfile.open(update, "x", format=tarfile.PAX_FORMAT) as archive:
            archive.addfile(tar_entry(before, ".", attrs))
            archive.addfile(tar_entry(before / "etc", "etc", attrs))
            archive.addfile(tar_entry(before / relative, relative.as_posix(), attrs, updated), BytesIO(updated))
        subprocess.run([tools / "mkfs.erofs", "--incremental=data", "--tar=f", output, update], check=True)
        helpers["restore_root_xattrs"](original, output, tools)
        helpers["restore_superblock"](original, output)
        with mounted(output, scratch / "candidate") as after:
            old, new = (helpers["inventory"](tree) for tree in (before, after))
            if set(old) != set(new) or (after / relative).read_bytes() != updated:
                raise ValueError("Rebuilt ODM has an unexpected path or property difference")
            for name, old_path in old.items():
                a, b = snapshot(old_path), snapshot(new[name])
                if name in (Path("etc"), relative):
                    # The rebuilt file and its parent may move to fresh EROFS inodes.
                    a, b = (a[:3] + a[4:5] + a[6:8] + a[9:], b[:3] + b[4:5] + b[6:8] + b[9:])
                if a != b or attrs(old_path) != attrs(new[name]):
                    raise ValueError(f"ODM filesystem metadata changed unexpectedly: {name}")
                if name != relative and old_path.is_file() and not old_path.is_symlink() and old_path.read_bytes() != new[name].read_bytes():
                    raise ValueError(f"Unrelated ODM file changed: {name}")
            if stat.S_IMODE(before.stat().st_mode) != stat.S_IMODE(after.stat().st_mode) or attrs(before) != attrs(after):
                raise ValueError("ODM root labels or permissions changed")
    env = {**os.environ, "PATH": str(tools) + os.pathsep + os.environ["PATH"]}
    subprocess.run([avb, "add_hashtree_footer", "--image", output, "--partition_size", str(ODM_BYTES),
                    "--partition_name", "odm", "--hash_algorithm", "sha256", "--algorithm", "SHA256_RSA4096",
                    "--key", key, "--salt", salt], env=env, check=True)
    subprocess.run([avb, "verify_image", "--image", output, "--key", key], env=env, check=True)
    if output.stat().st_size != ODM_BYTES:
        raise ValueError("ODM partition geometry changed")
    return value


def build(rom, tools, key, baseline, out):
    support = runpy.run_path(str(SIGNING / "build-boot-diagnostic-package.py"))
    signing = runpy.run_path(str(SIGNING / "ota-sign.py"))
    erofs = runpy.run_path(str(PROJECT / "integration-build/build-monster-manifest-root.py"))
    sha = support["sha"]
    trial, = baseline.glob("*-my_engineering-install-twrp-owner-signed.zip")
    if sha(trial.read_bytes()) != ENGINEERING_INSTALL_SHA:
        raise ValueError("Expected the exact validated engineering archive")
    with ZipFile(trial) as archive:
        updater = archive.read(support["UPDATER"])
        helper = archive.read("p3s-monster-manifest-delta.sh").decode()
    if sha(updater) != support["UPDATER_SHA"] or helper.count(VENDOR_BEFORE) != 1:
        raise ValueError("Unexpected recovery updater or baseline guard")
    helper = helper.replace(VENDOR_BEFORE, VENDOR_CURRENT).replace("payload)\n", '''odm)
    device=$(readlink -f "$2") || fail "cannot resolve ODM mapper"
    [ -b "$device" ] || fail "invalid ODM mapper"
    [ "$(cat "/sys/class/block/${device##*/}/size")" = 8192 ] || fail "unexpected ODM size"
    result=$(sha256sum "$device") || fail "cannot measure ODM"
    [ "${result%% *}" = "$3" ] || fail "unexpected ODM hash"
    ;;
payload)
''')
    subprocess.run(["sh", "-n"], input=helper.encode(), check=True)
    keys = PROJECT / "owner-signing"
    cert = keys / "package.x509.pem"
    if sha(signing["cert_der"](cert)) != support["OWNER_CERT_SHA"]:
        raise ValueError("Unexpected installed TWRP owner certificate")
    with ZipFile(rom) as archive:
        if archive.read("odm.transfer.list").splitlines() != [b"4", b"1024", b"0", b"0", b"new 2,0,1024"]:
            raise ValueError("Unexpected original ODM transfer")
        source = subprocess.check_output(["brotli", "-d", "-c"], input=archive.read("odm.new.dat.br"))
    if len(source) != ODM_BYTES or sha(source) != ODM_SHA:
        raise ValueError("Original ODM differs from the hardware-verified match")
    out.mkdir()
    with tempfile.TemporaryDirectory(dir=out) as folder:
        scratch = Path(folder)
        original, replacement = scratch / "original.img", scratch / "odm.img"
        original.write_bytes(source)
        version = rebuild(original, replacement, baseline / "my_engineering.img", tools, key, scratch, erofs, sha)
        candidate = replacement.read_bytes()
        for action, before, after in (("install", source, candidate), ("rollback", candidate, source)):
            compressed = subprocess.check_output(["brotli", "-q", "3", "-c"], input=after)
            if subprocess.check_output(["brotli", "-d", "-c"], input=compressed) != after:
                raise ValueError("ODM transfer did not round trip")
            script = f'''ui_print("Engineering read-only property trial {action}");
assert(package_extract_file("{Path(HELPER).name}", "{HELPER}"));
run_program("/sbin/sh", "{HELPER}", "check", "delta") == "0" || abort("Unexpected device state");
run_program("/sbin/sh", "{HELPER}", "system", map_partition("system"), "{SYSTEM_SHA}") == "0" || abort("System baseline mismatch");
assert(unmap_partition("system"));
run_program("/sbin/sh", "{HELPER}", "odm", map_partition("odm"), "{sha(before)}") == "0" || abort("Source ODM hash mismatch");
assert(unmap_partition("odm"));
assert(block_image_update(map_partition("odm"), package_extract_file("odm.transfer.list"), "odm.new.dat.br", "odm.patch.dat"));
run_program("/sbin/sh", "{HELPER}", "odm", map_partition("odm"), "{sha(after)}") == "0" || abort("Target ODM hash mismatch");
assert(unmap_partition("odm"));
ui_print("P3S_ENGINEERING_PROPERTY_{action.upper()}_VERIFIED");
'''
            name = f"SM-G998B-Monster-engineering-property-{action}-twrp-owner-signed.zip"
            path = scratch / name
            members = {support["UPDATER"]: updater, support["EDIFY"]: script.encode(), support["CERTIFICATE"]: cert.read_bytes(),
                       Path(HELPER).name: helper.encode(), "odm.transfer.list": b"4\n1024\n0\n0\nnew 2,0,1024\n",
                       "odm.new.dat.br": compressed, "odm.patch.dat": b""}
            with ZipFile(path, "x") as archive:
                for member, content in members.items():
                    archive.writestr(member, content)
            signer = signing["sign_zip"](path, keys / "package.pem", cert)
            digest = support["verify_cms"](path, cert, signer, scratch)
            with ZipFile(path) as archive:
                if archive.testzip() or any(archive.read(member) != content for member, content in members.items()):
                    raise ValueError("Signed ZIP contents differed")
            path.rename(out / name)
            (out / path.with_suffix(".receipt.json").name).write_text(json.dumps(
                {"archive_sha256": digest, "source_odm_sha256": sha(before), "target_odm_sha256": sha(after),
                 "property": PROPERTY_KEY, "donor_value": version, "persistent_write_partitions": ["odm"]}, indent=2) + "\n")
            print(out / name, flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for item in ("rom", "tools", "key", "baseline", "out"):
        parser.add_argument(item, type=Path)
    args = parser.parse_args()
    build(args.rom, args.tools, args.key, args.baseline, args.out)
