"""Make and independently replay reversible block updates for the three RC9 images."""
from hashlib import sha256
import json
from pathlib import Path
import runpy
import shutil
import subprocess
import sys
import tempfile
from zipfile import ZIP_STORED, ZipFile

HERE = Path(__file__).resolve().parent.parent
BUILD = runpy.run_path(str(HERE / "build-rc9-r4-native-hardware.py"))
PARTS = ("vendor", "odm", "system")
PINS = runpy.run_path(str(HERE / "package-rc9-slot2-selection.py"))
SPARSE = runpy.run_path(str(HERE / "build-monster-root-transfer.py"))
SUPPORT = runpy.run_path(str(HERE / "build-boot-diagnostic-package.py"))
SIGNING = runpy.run_path(str(HERE / "ota-sign.py"))
DELIVERY = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-launcher-unirender.py"))
REPLAY = runpy.run_path(str(HERE.parent / "boot-log-diagnostic/package-rc9-webview-memfd.py"))
CHECK = "p3s-native-hardware-check.sh"


def unchanged(source, ranges):
    total = source.stat().st_size // 4096
    cursor, gaps = 0, []
    for start, end in ranges:
        if cursor < start:
            gaps.append([cursor, start])
        cursor = end
    if cursor < total:
        gaps.append([cursor, total])
    digest = sha256()
    with source.open("rb") as f:
        for start, end in gaps:
            f.seek(start * 4096)
            remaining = (end - start) * 4096
            while remaining:
                data = f.read(min(1 << 20, remaining))
                if not data:
                    raise ValueError("Short immutable-range read")
                digest.update(data)
                remaining -= len(data)
    return gaps, digest.hexdigest()


def guard(parts, action, destination, companions=None):
    if companions is None:
        companions = {name: PINS["COMPANIONS"][name] for name in ("system_ext", "product", "my_product")}
    text = ["""#!/sbin/sh
set -eu
fail() { echo "RC9 hardware guard: $*" >&2; exit 1; }
partition_sha256() { result=$(sha256sum "$1") || exit 1; echo "${result%% *}"; }
device_ok() {
    [ -b "$1" ] || fail "Missing block device"
    target=$(readlink -f "$1") || exit 1
    devno=$(cat "/sys/class/block/${target##*/}/dev") || exit 1
    case "$devno" in ''|*[!0-9:]*) exit 1;; esac
    mounts=$(cat /proc/self/mountinfo) || exit 1
    if echo "$mounts" | awk -v n="$devno" '$3==n{seen=1} END{exit !seen}'; then fail "$1 is mounted"; fi
}
mode=$1
shift
case "$mode" in check) ;; verify) sync || exit 1 ;; *) exit 1 ;; esac
"""]
    text.append(f'[ "$#" -eq {len(parts) + len(companions)} ] || exit 1\n')
    text.append('if [ "$mode" = check ]; then\n')
    for name, digest in PINS["PHYSICAL"].items():
        text.append(f'  [ "$(partition_sha256 /dev/block/by-name/{name})" = {digest} ] || fail "{name} baseline"\n')
    for index, (name, digest) in enumerate(companions.items(), len(parts) + 1):
        text.append(f'  [ "$(partition_sha256 "${index}")" = {digest} ] || fail "{name} baseline"\n')
    text.append('fi\n')
    for index, name in enumerate(parts, 1):
        part = parts[name]
        before, after = part["hashes"]
        expected = before if action == "rollback" else after
        text.append(f'device="${index}"\ndevice_ok "$device"\n'
                    f'[ "$(blockdev --getsize64 "$device")" = {part["size"]} ] || fail "{name} size"\n'
                    f'actual=$(partition_sha256 "$device") || exit 1\n'
                    f'if [ "$mode" = verify ]; then [ "$actual" = {expected} ] || fail "{name} readback";\n'
                    f'elif [ "$actual" != {before} ] && [ "$actual" != {after} ]; then\n')
        # A retry or rollback can repair an interrupted write only if every byte outside
        # the signed write set still matches. No copy of user storage is involved.
        text.append('  immutable=$({\n')
        for start, end in part["gaps"]:
            text.append(f'    dd if="$device" bs=4096 skip={start} count={end-start} 2>/dev/null || exit 1\n')
        text.append('  } | sha256sum) || exit 1\n')
        text.append(f'  [ "${{immutable%% *}}" = {part["immutable_sha256"]} ] || fail "{name} differs outside signed update"\nfi\n')
    destination.write_text("".join(text))
    subprocess.run(["sh", "-n", destination], check=True)
    return destination.read_bytes()


def package(staged, output, *, sources=None, baseline=None, companions=None, updater_archive=None,
            label="native-hardware", preflight=False):
    output.mkdir(exist_ok=True)
    if sources is None:
        sources = {name: BUILD["SOURCES"][name] for name in PARTS}
    if baseline is None:
        baseline = BUILD["BEFORE"]
    if companions is None:
        companions = {name: PINS["COMPANIONS"][name] for name in ("system_ext", "product", "my_product")}
    cert, key = (HERE.parent / "owner-signing" / name for name in ("package.x509.pem", "package.pem"))
    cert_hash = sha256(SIGNING["cert_der"](cert)).hexdigest()
    if updater_archive is None:
        current = BUILD["SOURCES"]["system"].parent
        updater_archive = next(current.glob("*-install-owner-signed.zip"))
    with ZipFile(updater_archive) as z:
        updater = z.read(SUPPORT["UPDATER"])
    if cert_hash != SUPPORT["OWNER_CERT_SHA"] or sha256(updater).hexdigest() != SUPPORT["UPDATER_SHA"]:
        raise ValueError("Unrecognized recovery updater or owner certificate")
    with tempfile.TemporaryDirectory(prefix="p3s-hardware-delivery-") as d:
        tmp, parts = Path(d), {}
        for part, old in sources.items():
            new = staged / f"{part}.img"
            sub = tmp / part
            sub.mkdir()
            ranges, data, hashes = SPARSE["compare"](old, new, sub, image_bytes=old.stat().st_size)
            if hashes[0] != baseline[part]:
                raise ValueError(f"Unexpected {part} baseline")
            gaps, digest = unchanged(old, ranges)
            if not gaps or unchanged(new, ranges) != (gaps, digest):
                raise ValueError(f"Invalid recovery write set for {part}")
            parts[part] = dict(ranges=ranges, data=data, hashes=hashes, gaps=gaps,
                               immutable_sha256=digest, size=old.stat().st_size)
        staged_packages = []
        actions = ("preflight", "install", "rollback") if preflight else ("install", "rollback")
        for action in actions:
            work = tmp / action
            work.mkdir()
            destinations = ", ".join(f'map_partition("{n}")' for n in (*parts, *companions))
            control = DELIVERY["installer"]("preflight").decode().split("assert(package_extract_file", 1)[0]
            control += f'assert(package_extract_file("{CHECK}", "/tmp/{CHECK}"));\n'
            control += f'run_program("/sbin/sh", "/tmp/{CHECK}", "check", {destinations}) == "0" || abort("RC9 hardware baseline mismatch or mounted partition");\n'
            archive = work / f"SM-G998B-RC9-r4-{label}-{action}-owner-signed.zip"
            with ZipFile(archive, "x", compression=ZIP_STORED) as z:
                z.writestr(SUPPORT["UPDATER"], updater)
                z.writestr(SUPPORT["CERTIFICATE"], cert.read_bytes())
                z.writestr(CHECK, guard(parts, action, work / CHECK, companions))
                for part in (() if action == "preflight" else parts):
                    sub = work / part
                    sub.mkdir()
                    idx = 1 if action == "install" else 0
                    info = parts[part]
                    transfer, br, _ = SPARSE["compressed_transfer"](info["ranges"], info["data"][idx], sub)
                    base = sources[part] if idx else staged / f"{part}.img"
                    REPLAY["verify_transfer"](base, br, transfer, info["ranges"], 4096, info["hashes"][idx])
                    z.writestr(f"{part}.transfer.list", transfer)
                    z.writestr(f"{part}.patch.dat", b"")
                    z.write(br, f"{part}.new.dat.br")
                    control += f'assert(block_image_update(map_partition("{part}"), package_extract_file("{part}.transfer.list"), "{part}.new.dat.br", "{part}.patch.dat"));\n'
                if action != "preflight":
                    control += f'run_program("/sbin/sh", "/tmp/{CHECK}", "verify", {destinations}) == "0" || abort("RC9 update readback failed");\n'
                control += f'ui_print("RC9 {label} {action} verified");\n'
                z.writestr(SUPPORT["EDIFY"], control)
            signed = SIGNING["sign_zip"](archive, key, cert)
            digest = SUPPORT["verify_cms"](archive, cert, signed, work)
            with ZipFile(archive) as z:
                if z.testzip() or z.read(SUPPORT["EDIFY"]).decode() != control:
                    raise ValueError("Archive validation failed")
            receipt = archive.with_suffix(".zip.receipt.json")
            receipt.write_text(json.dumps({"sha256": digest, "certificate_sha256": cert_hash,
                "written_partitions": [] if action == "preflight" else list(parts), "untouched_data": True,
                "replayed_against_full_images": action != "preflight", "device_boot_tested": False,
                "partition_hashes_install_order_before_after": {p: parts[p]["hashes"] for p in parts}
            }, indent=2) + "\n")
            staged_packages += [archive, receipt]
        for path in staged_packages:
            target = output / path.name
            if target.exists():
                raise FileExistsError(target)
            shutil.copyfile(path, target)
        print(f"Verified {len(actions)} owner CMS signatures and {2 * len(parts)} full partition replays.",
              flush=True)


if __name__ == "__main__":
    package(*map(Path, sys.argv[1:]))
