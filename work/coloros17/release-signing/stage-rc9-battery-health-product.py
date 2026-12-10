#!/usr/bin/env python3
"""Stage and package the two-string Battery Health overlay for verified RC9 Product."""

import argparse
from hashlib import file_digest
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile


PROJECT = Path(__file__).resolve().parents[1]
EROFS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
AVB = PROJECT / "donor-research/aosp-avbtool-native.py"
SOURCE = "9fcc0a1c4e231ee881d8a89e49b32f376e899e4158a4e6cc6757e30f6cee9e35"
OVERLAY_SHA = "3e59c032ee9642fb804b9ed93e0768f42a0d95fcf155461710ea2fe7b6003604"
TARGET = Path("overlay/P3SBatteryHealthOverlay.apk")
LABEL = "u:object_r:system_file:s0"
CORE_BYTES = 163_524_608
IMAGE_BYTES = 165_396_480
BLOCK = 4096
SALT = "b10ae09d1db1f90348122e555e46ddba"
PROPERTIES = ("com.android.build.oplus_custom_images.os_version:11",
              "com.android.build.oplus_custom_images.security_patch:2020-10-05")
COMPANIONS = {
    "system": "97cf25e9f2c6c64403607eba31bcf23eee67f93bc4ed868cdb4ba5f5ca34f81f",
    "system_ext": "223677685a4e124330f168b5898243e2c3d0cb18843ab02960d91e8330671837",
    "odm": "3169cd03013faf17ae29034c2da87e9de38b88c7f8b8fe9f6e0778cb0acc8844",
    "vendor": "42707376d5d179d8f2b09730a0b9e37d30f7a4522d19f248ebd0815c3fe38545",
}


def digest(path):
    with path.open("rb") as stream:
        return file_digest(stream, "sha256").hexdigest()


def write_tar(path, root, overlay, attrs, target):
    with tarfile.open(path, "x", format=tarfile.PAX_FORMAT) as archive:
        for name in (Path("."), target.parent):
            source = root / name
            entry = archive.gettarinfo(str(source), name.as_posix())
            seconds, nanos = divmod(source.lstat().st_mtime_ns, 1_000_000_000)
            entry.pax_headers["mtime"] = f"{seconds}.{nanos:09d}"
            # The root's shared-xattr reference is restored after mkfs runs.
            if name != Path("."):
                entry.pax_headers.update({f"SCHILY.xattr.{key}": value.decode("utf-8", "surrogateescape")
                                          for key, value in attrs(source).items()})
            archive.addfile(entry)
        entry = tarfile.TarInfo(str(target))
        entry.mode = 0o644
        entry.mtime = int((root / target.parent).lstat().st_mtime)
        entry.pax_headers["SCHILY.xattr.security.selinux"] = LABEL + "\0"
        entry.size = len(overlay)
        archive.addfile(entry, BytesIO(overlay))


def verify(before, after, helpers, target, overlay_sha):
    inventory, snapshot, attrs = (helpers[key] for key in ("inventory", "snapshot", "attrs"))
    old = {Path("."): before, **inventory(before)}
    new = {Path("."): after, **inventory(after)}
    if new.keys() - old.keys() != {target} or old.keys() - new.keys():
        raise ValueError(f"The only new Product path must be {target}")
    for name, path in old.items():
        a, b = snapshot(path), snapshot(new[name])
        if name in (Path("."), target.parent):
            # Directories can grow or receive a new inode without changing permissions.
            a, b = (record[:3] + record[4:5] + record[6:] for record in (a, b))
        if a != b or (path.is_file() and not path.is_symlink() and digest(path) != digest(new[name])):
            raise ValueError(f"Unrelated Product path changed: {name}")
    overlay = new[target]
    info = overlay.lstat()
    if ((info.st_uid, info.st_gid, info.st_mode) != (0, 0, stat.S_IFREG | 0o644)
            or attrs(overlay).get("security.selinux", b"").rstrip(b"\0") != LABEL.encode()
            or digest(overlay) != overlay_sha):
        raise ValueError("Overlay content or metadata does not match the verified APK")
    return len(old)


def stage(source, overlay, output, *, source_sha=SOURCE, overlay_sha=OVERLAY_SHA,
          target=TARGET, core_bytes=CORE_BYTES):
    if source.stat().st_size != IMAGE_BYTES or digest(source) != source_sha or digest(overlay) != overlay_sha:
        raise ValueError("Expected the exact Product image and the verified signed overlay")
    output.mkdir(exist_ok=True, parents=True)
    image = output / "product.img"
    receipt = output / "product-receipt.json"
    if image.exists() or receipt.exists():
        raise FileExistsError("Choose unused Product staging paths")
    helpers = runpy.run_path(str(PROJECT / "integration-build/build-monster-manifest-root.py"))
    overlay_bytes = overlay.read_bytes()
    avb_env = dict(os.environ, PATH=str(EROFS) + os.pathsep + os.environ["PATH"])
    with tempfile.TemporaryDirectory(prefix="rc9-overlay-product-") as folder:
        scratch = Path(folder)
        original = scratch / "original/product.img"
        original.parent.mkdir()
        candidate = scratch / "product.img"
        shutil.copyfile(source, original)
        subprocess.run([sys.executable, AVB, "verify_image", "--image", original], env=avb_env, check=True)
        with original.open("rb") as a, candidate.open("xb") as b:
            b.write(a.read(core_bytes))
        tar = scratch / "product-overlay.tar"
        with helpers["mounted"](original, scratch / "before") as before:
            write_tar(tar, before, overlay_bytes, helpers["attrs"], target)
            subprocess.run([EROFS / "mkfs.erofs", "--preserve-mtime", "--incremental=data", "--tar=f", candidate, tar], check=True)
            helpers["restore_root_xattrs"](original, candidate, EROFS)
            helpers["restore_superblock"](original, candidate)
            subprocess.run([EROFS / "fsck.erofs", "--extract", candidate], check=True)
            with helpers["mounted"](candidate, scratch / "after") as after:
                count = verify(before, after, helpers, target, overlay_sha)
        revised_core = candidate.stat().st_size
        flags = ["--image", candidate, "--partition_name", "product", "--partition_size", str(IMAGE_BYTES),
                 "--hash_algorithm", "sha256", "--algorithm", "NONE", "--salt", SALT, "--do_not_generate_fec"]
        for prop in PROPERTIES:
            flags.extend(("--prop", prop))
        subprocess.run([sys.executable, AVB, "add_hashtree_footer", *flags], env=avb_env, check=True)
        subprocess.run([sys.executable, AVB, "verify_image", "--image", candidate], env=avb_env, check=True)
        if candidate.stat().st_size != IMAGE_BYTES:
            raise ValueError("The staged Product image did not retain its original partition size")
        with original.open("rb") as old, candidate.open("rb") as new:
            changed = [index for index in range(IMAGE_BYTES // BLOCK) if old.read(BLOCK) != new.read(BLOCK)]
        result = {"model": "SM-G998B", "source_product_sha256": source_sha, "product_sha256": digest(candidate),
                  "image_bytes": IMAGE_BYTES, "erofs_core_bytes": revised_core, "paths_verified": count,
                  "only_added_file": "/product/" + str(target), "overlay_apk_sha256": overlay_sha,
                  "changed_blocks": changed, "erofs_and_avb_verified": True, "selinux_policy_changed": False}
        with image.open("xb") as stream, candidate.open("rb") as staged:
            shutil.copyfileobj(staged, stream)
        if digest(image) != result["product_sha256"]:
            raise ValueError("The copied Product image differs from the verified candidate")
        receipt.write_text(json.dumps(result, indent=2) + "\n")
        print(json.dumps({key: value for key, value in result.items() if key != "changed_blocks"}), flush=True)


def package(updater, source, staged, output):
    common_path = PROJECT / "boot-log-diagnostic"
    common = runpy.run_path(str(common_path / "package-rc9-launcher-unirender.py"))
    guards = runpy.run_path(str(common_path / "package-rc9-native-lru-product.py"))
    image = staged / "product.img"
    proof = json.loads((staged / "product-receipt.json").read_bytes())
    if (proof["source_product_sha256"] != SOURCE or proof["overlay_apk_sha256"] != OVERLAY_SHA
            or not proof["erofs_and_avb_verified"] or proof["only_added_file"] != "/product/" + str(TARGET)):
        raise ValueError("Expected the exact Battery Health Product receipt")

    def validate_delta(ranges, _positions, block):
        actual = [index for start, end in ranges for index in range(start, end)]
        if block != BLOCK or actual != proof["changed_blocks"]:
            raise ValueError("Sparse transfer does not match the verified Product blocks")

    output.mkdir(exist_ok=True, parents=True)
    common["build_pair"](
        updater, source, image, output, partition="product", label="battery-health-rro",
        expected_hashes=(SOURCE, proof["product_sha256"]), image_bytes=IMAGE_BYTES,
        mount_pattern=guards["MOUNTS"], validate_delta=validate_delta,
        guard_factory=lambda before, after: guards["guard"](before, after, IMAGE_BYTES, COMPANIONS),
        companion_hashes=COMPANIONS, include_preflight=True, reproducible=True,
    )


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    commands = cli.add_subparsers(dest="command", required=True)
    actions = {"stage": stage, "package": package}
    for name, fields in (("stage", ("source", "overlay", "output")),
                         ("package", ("updater", "source", "staged", "output"))):
        parser = commands.add_parser(name)
        for field in fields:
            parser.add_argument(f"--{field}", type=Path, required=True)
    args = vars(cli.parse_args())
    actions[args.pop("command")](**args)
