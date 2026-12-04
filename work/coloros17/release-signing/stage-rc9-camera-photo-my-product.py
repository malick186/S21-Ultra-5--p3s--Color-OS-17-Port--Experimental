#!/usr/bin/env python3
"""Stage the audited CameraUnit SDK in its RC9 My Product overlay inode."""

import argparse
from hashlib import file_digest, sha256
from io import BytesIO
import json
import os
from pathlib import Path
import runpy
import stat
import subprocess
import sys
import tarfile
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
TOOLS = Path("/opt/codex-rom/monsterrom-p3s/source/out/tools/bin")
AVB = PROJECT / "donor-research/aosp-avbtool-native.py"
TARGET = Path("product_overlay/framework/com.oplus.camera.unit.sdk.jar")
SOURCE_SHA = "0380fc539887759146cd08b9c761c9dc75f60f4334c885e4186a7bc20102319b"
SOURCE_JAR = "e1354cb85f6157cf5f094c2617f2e87c2936c5b4f5f40758581fb8878b276215"
TRIAL_JAR = "5318df1c6c19285418fff4c0efa39e516c025a4c6f02fd514036c13151d0eb34"
PREVIEW_JAR = "0669ca617dbc0bc6e11c1c8933364f2de2bf8a8ffe7b42c1fb288c64b7d08d1d"
ERROR_ORIGIN_JAR = "7b33017181ed22d8f9f415118c9b66ee96b49f170cc4491dbc69c5d21815db55"
OWNER_CHILD = "c45125729cbd260e694dfd96badf97d0125e968b22cfd2bc3b95e40e6400d1e0"
IMAGE_BYTES = 2_890_846_208
CORE_BYTES = 2_859_425_792
TREE_OFFSET = 2_881_945_600
SALT = "302b208eab0269d3237882e3e509f079"
PROPERTIES = {"com.android.build.oplus_custom_images.os_version": "11",
              "com.android.build.oplus_custom_images.security_patch": "2020-10-05"}


def digest(path):
    with path.open("rb", buffering=16 << 20) as stream:
        return file_digest(stream, "sha256").hexdigest()


def copy_core(source, candidate):
    with source.open("rb") as original, candidate.open("xb") as output:
        remaining = CORE_BYTES
        while remaining:
            block = original.read(min(remaining, 16 << 20))
            if not block:
                raise ValueError("The source My Product core was truncated")
            output.write(block)
            remaining -= len(block)


def tar_update(archive_path, root, data, attrs):
    with tarfile.open(archive_path, "x", format=tarfile.PAX_FORMAT) as archive:
        for name in (Path("."), TARGET.parent.parent, TARGET.parent, TARGET):
            source = root / name
            entry = archive.gettarinfo(str(source), name.as_posix())
            seconds, nanos = divmod(source.lstat().st_mtime_ns, 1_000_000_000)
            entry.pax_headers["mtime"] = f"{seconds}.{nanos:09d}"
            # This incremental mkfs restores the 16-byte shared-xattr root separately.
            if name != Path("."):
                entry.pax_headers.update({f"SCHILY.xattr.{key}": value.decode("utf-8", "surrogateescape")
                                          for key, value in attrs(source).items()})
            if name == TARGET:
                entry.size = len(data)
                archive.addfile(entry, BytesIO(data))
            else:
                archive.addfile(entry)


def verify_tree(before, after, data, helpers):
    inventory, snapshot = (helpers[name] for name in ("inventory", "snapshot"))
    original = {Path("."): before, **inventory(before)}
    candidate = {Path("."): after, **inventory(after)}
    if original.keys() != candidate.keys():
        raise ValueError("My Product path inventory changed")
    updated_inodes = {TARGET, TARGET.parent, TARGET.parent.parent, Path(".")}
    for name, source in original.items():
        target = candidate[name]
        old, new = snapshot(source), snapshot(target)
        if name in updated_inodes:
            # Directories may be re-encoded and the SDK may move to a different inode.
            old, new = (entry[:3] + entry[4:5] + entry[6:] for entry in (old, new))
        if old != new:
            raise ValueError(f"Unexpected My Product metadata change on {name}: {old!r} != {new!r}")
        if name == TARGET:
            if target.read_bytes() != data:
                raise ValueError("The CameraUnit overlay SDK failed readback")
        elif stat.S_ISREG(source.lstat().st_mode) and digest(source) != digest(target):
            raise ValueError(f"Unexpected My Product file content change on {name}")
    return len(original)


def stage(source, sdk, output, preview_sdk_receipt=None, error_origin_sdk_receipt=None):
    if not output.is_dir() or source.stat().st_size != IMAGE_BYTES:
        raise ValueError("Expected the exact RC9 My Product and an existing output directory")
    data = sdk.read_bytes()
    sdk_digest = sha256(data).hexdigest()
    if preview_sdk_receipt is not None and error_origin_sdk_receipt is not None:
        raise ValueError("Choose one verified Camera SDK revision")
    if error_origin_sdk_receipt is not None:
        sdk_report = json.loads(error_origin_sdk_receipt.read_bytes())
        expected = {
            "model": "SM-G998B", "source_sdk_sha256": PREVIEW_JAR, "sdk_sha256": ERROR_ORIGIN_JAR,
            "classes_verified": 3500, "logs_original_camera2_device_error_code": True,
            "diagnostic_origins": ["framework_device_error", "sdk_open_exception", "sdk_stop_preview_exception"],
            "callbacks_changed": False, "camera_authentication_changed": False, "selinux_policy_changed": False,
        }
        if sdk_digest != ERROR_ORIGIN_JAR or any(sdk_report.get(name) != value for name, value in expected.items()):
            raise ValueError("Expected the verified Camera2 error-origin SDK and receipt")
        variant = "error-origin"
    elif preview_sdk_receipt is not None:
        sdk_report = json.loads(preview_sdk_receipt.read_bytes())
        expected = {
            "model": "SM-G998B", "source_sdk_sha256": TRIAL_JAR, "sdk_sha256": sdk_digest,
            "only_changed_class": "Lcom/oplus/ocs/camera/producer/info/CameraDeviceInfoImpl;",
            "only_changed_method": ".method public getSupportPreviewSize(I)Ljava/util/List;",
            "empty_preview_list_uses_camera2_sizes": True, "camera_authentication_changed": False,
        }
        if any(sdk_report.get(name) != value for name, value in expected.items()):
            raise ValueError("Expected the verified preview-size SDK and matching receipt")
        variant = "preview-size"
    else:
        if sdk_digest != TRIAL_JAR:
            raise ValueError("Expected the audited Photo-only SDK JAR")
        variant = "photo"
    image = output / "my_product.img"
    receipt = output / f"native-camera-{variant}-my-product-receipt.json"
    if image.exists() or receipt.exists():
        raise FileExistsError("Choose unused My Product output paths")

    tools = runpy.run_path(str(PROJECT / "integration-build/build-monster-manifest-root.py"))
    avb = runpy.run_path(str(AVB))
    key = PROJECT / "owner-signing/child.pem"
    if sha256(avb["RSAPublicKey"](str(key)).encode()).hexdigest() != OWNER_CHILD:
        raise ValueError("The owner AVB child key differs")
    with source.open("rb") as stream:
        stream.seek(-64, 2)
        original_footer = avb["AvbFooter"](stream.read(64))
    if (original_footer.original_image_size, original_footer.vbmeta_offset, original_footer.vbmeta_size) != (
            CORE_BYTES, TREE_OFFSET, 2304):
        raise ValueError("Unexpected My Product source AVB geometry")

    print("Verifying the exact source My Product image", flush=True)
    if digest(source) != SOURCE_SHA:
        raise ValueError("The My Product source differs from the live baseline")

    with tempfile.TemporaryDirectory(prefix="rc9-photo-my-product-", dir=output) as folder:
        work = Path(folder)
        candidate = work / "my_product.img"
        print("Copying the My Product filesystem core into the output volume", flush=True)
        copy_core(source, candidate)
        archive = work / "camera-unit-sdk.tar"
        with tools["mounted"](source, work / "before") as before:
            if digest(before / TARGET) != SOURCE_JAR or (before / (str(TARGET) + ".fsv_meta")).exists():
                raise ValueError("The observed CameraUnit overlay source differs")
            tar_update(archive, before, data, tools["attrs"])
            print("Applying the SDK replacement to the EROFS image", flush=True)
            subprocess.run([TOOLS / "mkfs.erofs", "--quiet", "--preserve-mtime", "--incremental=data",
                            "--tar=f", candidate, archive], check=True)
            tools["restore_root_xattrs"](source, candidate, TOOLS)
            tools["restore_superblock"](source, candidate)
            print("Verifying all retained My Product files and metadata", flush=True)
            with tools["mounted"](candidate, work / "after") as after:
                paths = verify_tree(before, after, data, tools)
        core_bytes = candidate.stat().st_size
        args = ["--image", candidate, "--partition_name", "my_product", "--partition_size", str(IMAGE_BYTES),
                "--hash_algorithm", "sha256", "--algorithm", "SHA256_RSA4096", "--key", key, "--salt", SALT,
                "--do_not_generate_fec"]
        for name, value in PROPERTIES.items():
            args += ["--prop", f"{name}:{value}"]
        env = dict(os.environ, PATH=str(TOOLS) + os.pathsep + os.environ["PATH"])
        print(f"Signing the verified {core_bytes}-byte My Product EROFS core", flush=True)
        subprocess.run([sys.executable, AVB, "add_hashtree_footer", *args], env=env, check=True)
        subprocess.run([sys.executable, AVB, "verify_image", "--image", candidate, "--key", key], env=env, check=True)
        subprocess.run([TOOLS / "fsck.erofs", "--extract", candidate], check=True)
        if candidate.stat().st_size != IMAGE_BYTES:
            raise ValueError("My Product candidate does not match the handset partition size")

        updated = digest(candidate)
        candidate.rename(image)
        report = {
            "model": "SM-G998B", "source_sha256": SOURCE_SHA, "my_product_sha256": updated,
            "image_bytes": IMAGE_BYTES, "erofs_core_bytes": core_bytes, "paths_verified": paths,
            "only_changed_file": "/my_product/" + str(TARGET), "sdk_sha256": sdk_digest,
            "standalone_owner_avb_verified": True, "erofs_check_passed": True,
            "camera_permissions_changed": False, "handset_execution_verified": False,
        }
        if variant != "photo":
            report["based_on_photo_only_sdk"] = True
        if variant == "error-origin":
            report["based_on_preview_size_sdk"] = True
        receipt.write_text(json.dumps(report, indent=2) + "\n")
        print(receipt.read_text(), flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for field in ("source", "sdk", "output"):
        parser.add_argument(f"--{field}", type=Path, required=True)
    revision = parser.add_mutually_exclusive_group()
    revision.add_argument("--preview-sdk-receipt", type=Path)
    revision.add_argument("--error-origin-sdk-receipt", type=Path)
    stage(**vars(parser.parse_args()))
