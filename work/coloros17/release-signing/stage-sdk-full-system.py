#!/usr/bin/env python3
"""Stage a measured System fix in its exact EROFS extent."""

import argparse
import ctypes
from hashlib import sha256
import json
from pathlib import Path
import runpy
import subprocess
import sys
import tempfile


HERE = Path(__file__).resolve().parent
PROJECT = HERE.parent
PATH = "/system/etc/selinux/plat_property_contexts"
SOURCE_HASH = "dc3bc31dc7fae1e2d8de900bc15179c5742005bb9f8bb03daf2c6a554bac8940"
CORE_BYTES = 801_275_904
IMAGE_BYTES = 807_600_128
CLUSTER = (0, 0, 70209, 70209, 283156480, 283172864, 16384)
DALVIK_SOURCE_HASH = "4fe0228398165432a84089970a2cbbe363f17c8d88a841d0916254fe3bb28bd0"
DALVIK_PATH = "/system/etc/init/hw/init.rc"
DALVIK_BEFORE = b"    mkdir /data/dalvik-cache 0771 root root encryption=Require"
DALVIK_AFTER = b"    mkdir /data/dalvik-cache 0771 root root encryption=None   "
MEMFD_SOURCE_HASH = "395c19b0bd242c4d9ccc8b7aef7e2b8cfd10f499d76cbf70caacd8084c5f31e1"
MEMFD_COMMENT = b"    # p3s verified ColorOS .203 product overlays"
MEMFD_COMMAND = b"    setprop sys.use_memfd true"
MEMFD_SYSTEM = "2645ec54ac6c505b888a9acff5125f700ae2c9ca3c1a526e6e6ffc5eda2677c2"
SF_PATH = "/system/bin/surfaceflinger"
SF_SHA = "aba1a55bd7e84b307d5658f156b49341649559fa4d1a130d4339a3e71211606e"
SF_RETRY_OFFSET = 0x35F894
SF_RETRY_BRANCH = bytes.fromhex("c0 01 00 34")
SF_SKIP_BRANCH = bytes.fromhex("0e 00 00 14")
SF_GPU_SYSTEM = "e78b3d96bbc5a07f17df4a3118f866a917a194661256397a2f0a5ca3d5ba23bb"
AUDIO_USB_SYSTEM = "9fc3995be0cb7ca55ab91f02c655a19b0287bbe5eb5548a0ad108234613a473c"
QTI_PERF_SYSTEM = "7ea765f6dea1403b885085789df8eaff62096da43995e8667ff8bc72b8c464b7"
UNISKIA_SYSTEM = "8b5177e62cd1ba3f9df7750fec81559d69f6d45e6e193e40e00bf18d7eb6c773"
WEBVIEW_LIBCUTILS_PATH = "/system/lib64/libcutils.so"
WEBVIEW_LIBCUTILS_SHA = "3d51b9f757f4233856ac3420923badf3ee96221fdca5a24684ae4bd640c4a872"
WEBVIEW_LIBCUTILS_PATCHED_SHA = "052064ce9cc2c6b5aebde252fc3c52784038b15190323c1e98caf90d6a7bfec8"
WEBVIEW_CLASSIFIER_RANGE = (0x227B4, 0x2292C)
WEBVIEW_UNWIND_RANGE = (0x13A59, 0x13A7C)
WEBVIEW_LIBCUTILS_EXTENTS = (
    (2, 78592, 125627, 47035, 679387136, 679403520, 16384),
    (3, 125627, 151470, 25843, 679403520, 679419904, 16384),
)
UNISKIA_RETRY_OFFSET = 0x36136C
AUDIO_MOUNT = (b"    mount overlay overlay-p3s-arm32 /system/lib ro noatime "
               b"redirect_dir=nofollow,override_creds=off,lowerdir=/vendor/p3s-arm32:/system/lib")


def active_lines(data):
    return sorted(line.split() for line in data.splitlines() if line.strip() and not line.lstrip().startswith(b"#"))


def encode_contexts(source, label):
    canonical = label(source)
    addition, = set(map(tuple, active_lines(canonical))) - set(map(tuple, active_lines(source)))
    comment, = [line for line in source[:CLUSTER[2]].splitlines()
                if line.startswith(b'#line 1 "out/soong/.intermediates/system/sepolicy/contexts/plat_property')]
    entry = b" ".join(addition)
    if len(entry) > len(comment):
        raise ValueError("The generated source marker cannot hold the measured property rule")
    corrected = source.replace(comment, entry.ljust(len(comment)), 1)
    if len(corrected) != len(source) or active_lines(corrected) != active_lines(canonical):
        raise ValueError("The candidate does not preserve all existing active property labels")
    return corrected


def replace_cluster(source, candidate, before, after, cluster):
    _, low, high, length, start, end, capacity = cluster
    lz4 = ctypes.CDLL("liblz4.so.1")
    decode = lz4.LZ4_decompress_safe_partial
    encode = lz4.LZ4_compress_HC
    for operation in (encode, decode):
        operation.argtypes = [ctypes.c_char_p, ctypes.c_char_p, ctypes.c_int, ctypes.c_int, ctypes.c_int]
        operation.restype = ctypes.c_int

    with source.open("rb") as original, candidate.open("r+b") as output:
        original.seek(start)
        extent = original.read(capacity)
        if length <= capacity and extent[:length] == before[low:high]:
            output.seek(start)
            output.write(after[low:high])
            return
        payload = extent.lstrip(b"\0")
        raw = ctypes.create_string_buffer(length)
        if decode(payload, raw, len(payload), length, length) != length or raw.raw != before[low:high]:
            raise ValueError("The source extent does not decode to the measured file contents")
        packed = ctypes.create_string_buffer(capacity)
        size = encode(after[low:high], packed, length, capacity, 12)
        if not 0 < size <= capacity:
            raise ValueError("The changed file exceeds the original LZ4 extent")
        output.seek(start)
        output.write(packed.raw[:size].rjust(end - start, b"\0"))


def audio_usb_changes(read, dump, source):
    build_path = "/system/build.prop"
    props = read(dump, "--cat", f"--path={build_path}", source)
    if props.splitlines().count(b"ro.adb.secure=1") != 1 or b"persist.sys.usb.config=" in props:
        raise ValueError("Expected the secure RC9 build property defaults")
    before = b"# These properties identify this partition image."
    after = b"persist.sys.usb.config=adb".ljust(len(before))
    init = read(dump, "--cat", f"--path={DALVIK_PATH}", source)
    start = init.index(b"    # Android doesn't need kernel module autoloading")
    end = init.index(b"    write /proc/sys/kernel/modprobe", start)
    slot = init[start:end]
    newline = b"\r\n" if slot.endswith(b"\r\n") else b"\n"
    if len(slot.splitlines()) != 3 or len(AUDIO_MOUNT) + len(newline) > len(slot):
        raise ValueError("Unexpected room for the read-only ARM32 library overlay")
    action, *_ = init[init.rfind(b"\non ", 0, start) + 1:start].splitlines()
    if action != b"on early-init":
        raise ValueError("The planned overlay is outside early-init")
    return ((build_path, props, before, after),
            (DALVIK_PATH, init, slot, AUDIO_MOUNT.ljust(len(slot) - len(newline)) + newline))


def stage(source, output, dalvik_cache=False, memfd=False, sf_gpu_wait=False, audio_usb=False,
          qti_perf=False, sf_uniskia_wait=False, webview_memfd=None):
    previous = runpy.run_path(str(HERE / "stage-rc7-system.py"))
    read, hash_file, erofs, avb_path = (previous[key] for key in ("read", "hash_file", "EROFS", "AVB"))
    source_hash, path = (DALVIK_SOURCE_HASH, DALVIK_PATH) if dalvik_cache else (SOURCE_HASH, PATH)
    if webview_memfd is not None:
        source_hash, path = UNISKIA_SYSTEM, WEBVIEW_LIBCUTILS_PATH
    elif qti_perf:
        performance = runpy.run_path(str(HERE / "patch-qperformance.py"))
        source_hash, path = AUDIO_USB_SYSTEM, performance["JAR_PATH"]
    elif sf_uniskia_wait:
        source_hash, path = QTI_PERF_SYSTEM, SF_PATH
    elif audio_usb:
        source_hash = SF_GPU_SYSTEM
    elif memfd:
        source_hash, path = MEMFD_SOURCE_HASH, DALVIK_PATH
    elif sf_gpu_wait:
        source_hash, path = MEMFD_SYSTEM, SF_PATH
    if source.stat().st_size != IMAGE_BYTES or hash_file(source) != source_hash:
        raise ValueError("Expected the exact System source image for this fix")
    if not output.is_dir() or any((output / name).exists() for name in ("system.img", "system-receipt.json")):
        raise ValueError("Use an existing directory with unused System output paths")
    dump = erofs / "dump.erofs"
    original = read(dump, "--cat", f"--path={path}", source)
    extent_report = read(dump, "-e", f"--path={path}", source)
    extents = [tuple(map(int, row)) for row in previous["EXTENTS"].findall(extent_report)]
    if webview_memfd is not None:
        changed = webview_memfd.read_bytes()
        start, end = WEBVIEW_CLASSIFIER_RANGE
        unwind_start, unwind_end = WEBVIEW_UNWIND_RANGE
        if (len(original) != 334176 or len(changed) != len(original)
                or sha256(original).hexdigest() != WEBVIEW_LIBCUTILS_SHA
                or sha256(changed).hexdigest() != WEBVIEW_LIBCUTILS_PATCHED_SHA
                or changed[:unwind_start] != original[:unwind_start]
                or changed[unwind_end:start] != original[unwind_end:start] or changed[end:] != original[end:]):
            raise ValueError("Expected the exact ARM64 libcutils classifier and unwind correction")
        measured = tuple(extent for extent in extents
                         if original[extent[1]:extent[2]] != changed[extent[1]:extent[2]])
        if len(extents) != 10 or measured != WEBVIEW_LIBCUTILS_EXTENTS:
            raise ValueError("Unexpected libcutils EROFS extent map")
        edits = [(path, original, changed, extent) for extent in measured]
    elif qti_perf:
        changed = performance["patch_jar"](original)
        edits = [(path, original, changed, extent) for extent in extents
                 if original[extent[1]:extent[2]] != changed[extent[1]:extent[2]]]
        if not edits:
            raise ValueError("Expected a modified feedback call")
    elif audio_usb:
        edits = []
        for target, data, old, new in audio_usb_changes(read, dump, source):
            if data.count(old) != 1 or len(old) != len(new):
                raise ValueError(f"Expected exactly one measured span in {target}")
            offset = data.index(old)
            extent_rows = previous["EXTENTS"].findall(read(dump, "-e", f"--path={target}", source))
            extent, = [row for row in (tuple(map(int, item)) for item in extent_rows)
                       if row[1] <= offset and offset + len(old) <= row[2]]
            edits.append((target, data, data.replace(old, new, 1), extent))
    elif sf_gpu_wait or sf_uniskia_wait:
        offset = UNISKIA_RETRY_OFFSET if sf_uniskia_wait else SF_RETRY_OFFSET
        end_offset = offset + len(SF_RETRY_BRANCH)
        donor = original
        if sf_uniskia_wait and original[SF_RETRY_OFFSET:SF_RETRY_OFFSET + 4] == SF_SKIP_BRANCH:
            donor = original[:SF_RETRY_OFFSET] + SF_RETRY_BRANCH + original[SF_RETRY_OFFSET + 4:]
        if sha256(donor).hexdigest() != SF_SHA or original[offset:end_offset] != SF_RETRY_BRANCH:
            raise ValueError("Expected the exact traced SurfaceFlinger wait")
        # Take the existing branch to eglGetDisplay and leave the EGL code intact.
        changed = original[:offset] + SF_SKIP_BRANCH + original[end_offset:]
        cluster, = [extent for extent in extents if extent[1] <= offset and end_offset <= extent[2]]
    elif dalvik_cache or memfd:
        before, after = (MEMFD_COMMENT, MEMFD_COMMAND.ljust(len(MEMFD_COMMENT))) if memfd else (DALVIK_BEFORE, DALVIK_AFTER)
        if original.splitlines().count(before) != 1 or len(before) != len(after):
            raise ValueError("Expected the exact RC9 init line")
        position = original.index(before)
        if memfd:
            lines = original.splitlines()
            if lines[lines.index(before) - 1] != b"on early-init" or b"sys.use_memfd" in original:
                raise ValueError("Expected the unmodified early-init shared-memory selection")
        cluster, = [extent for extent in extents
                    if extent[1] <= position and position + len(before) <= extent[2]]
        changed = original.replace(before, after, 1)
    else:
        if len(extents) != 2 or extents[0] != CLUSTER:
            raise ValueError("Unexpected property-context EROFS geometry")
        label = runpy.run_path(str(PROJECT / "rc7-qemu/label-sdk-full.py"))["label"]
        changed = encode_contexts(original, label)
        cluster = CLUSTER
    if not (webview_memfd is not None or audio_usb or qti_perf):
        edits = [(path, original, changed, cluster)]
    avb = runpy.run_path(str(avb_path))
    hashtree = runpy.run_path(str(HERE / "avb-components.py"))["make_hashtree_tail"]

    with tempfile.TemporaryDirectory(prefix="sdk-full-", dir=output) as directory:
        scratch = Path(directory)
        image = scratch / "system.img"
        with source.open("rb") as inp, image.open("xb") as out:
            for offset in range(0, CORE_BYTES, 4 << 20):
                out.write(inp.read(min(4 << 20, CORE_BYTES - offset)))
            original_tail = inp.read()
        regions = []
        for target, data, updated_data, extent in edits:
            replace_cluster(source, image, data, updated_data, extent)
            regions.append(extent[4:6])
        for target, updated_data in {target: updated_data for target, _, updated_data, _ in edits}.items():
            if read(dump, "--cat", f"--path={target}", image) != updated_data:
                raise ValueError(f"The staged file failed EROFS readback: {target}")
        if webview_memfd is not None and read(dump, "-e", f"--path={path}", image) != extent_report:
            raise ValueError("The libcutils inode or extent metadata changed")
        with source.open("rb") as old, image.open("rb") as new:
            for offset in range(0, CORE_BYTES, 4 << 20):
                size = min(4 << 20, CORE_BYTES - offset)
                before, after = old.read(size), new.read(size)
                if before == after:
                    continue
                cursor = 0
                for start, end in sorted(regions):
                    first, last = max(0, start - offset), min(size, end - offset)
                    if first < last:
                        if before[cursor:first] != after[cursor:first]:
                            raise ValueError("Bytes changed outside the approved EROFS extents")
                        cursor = last
                if before[cursor:] != after[cursor:]:
                    raise ValueError("Bytes changed outside the approved EROFS extents")

        footer = avb["AvbFooter"](original_tail[-64:])
        offset = footer.vbmeta_offset - CORE_BYTES
        blob = original_tail[offset:offset + footer.vbmeta_size]
        header = avb["AvbVBMetaHeader"](blob[:256])
        offset = header.SIZE + header.authentication_data_block_size + header.descriptors_offset
        descriptor, = avb["parse_descriptors"](blob[offset:offset + header.descriptors_size])
        _, _, expected_tail = hashtree(avb, avb["Avb"](), source, "system", descriptor.salt)
        updated, size, tail = hashtree(avb, avb["Avb"](), image, "system", descriptor.salt)
        if expected_tail != original_tail or len(tail) != len(original_tail) or size != CORE_BYTES or updated.root_digest == descriptor.root_digest:
            raise ValueError("The regenerated System hashtree does not preserve exact partition geometry")
        with image.open("ab") as out:
            out.write(tail)
        read(sys.executable, avb_path, "verify_image", "--image", image)
        read(erofs / "fsck.erofs", "--extract", image)
        contents_field = "init_rc_sha256" if dalvik_cache or memfd else "property_contexts_sha256"
        path_field = "changed_init_file" if dalvik_cache or memfd else "changed_context"
        if sf_gpu_wait or sf_uniskia_wait:
            contents_field, path_field = "surfaceflinger_sha256", "changed_executable"
        receipt = {"model": "SM-G998B", "source_sha256": source_hash, "system_sha256": hash_file(image),
                   "image_bytes": image.stat().st_size,
                   "erofs_check_passed": True, "standalone_hashtree_verified": True,
                   "signed_recovery_installer": False, "handset_boot_verified": False}
        if webview_memfd is not None:
            receipt.update(webview_memfd_classifier=True, changed_library=path,
                           original_library_sha256=WEBVIEW_LIBCUTILS_SHA,
                           library_sha256=sha256(changed).hexdigest(), classifier_file_range=WEBVIEW_CLASSIFIER_RANGE,
                           unwind_fde_program_file_range=WEBVIEW_UNWIND_RANGE,
                           changed_filesystem_byte_ranges=regions, erofs_metadata_identical=True,
                           enforcing_policy_changed=False)
        elif qti_perf:
            receipt.update(qti_perf=True, changed_jar=path, jar_sha256=sha256(changed).hexdigest(),
                           changed_filesystem_byte_ranges=regions)
        elif audio_usb:
            receipt.update(audio_usb=True, changed_files=[target for target, *_ in edits],
                           changed_filesystem_byte_ranges=regions)
        else:
            receipt.update({contents_field: sha256(changed).hexdigest(), path_field: path,
                            "changed_filesystem_byte_range": regions[0]})
        if memfd:
            receipt["shared_memory_backend"] = "memfd"
        if sf_gpu_wait:
            receipt["surfaceflinger_qualcomm_wait_bypassed"] = True
        if sf_uniskia_wait:
            receipt["surfaceflinger_uniskia_qualcomm_wait_bypassed"] = True
        (scratch / "system-receipt.json").write_text(json.dumps(receipt, indent=2) + "\n")
        for name in ("system-receipt.json", "system.img"):
            (scratch / name).rename(output / name)
        print(json.dumps(receipt, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("source", type=Path)
    parser.add_argument("output", type=Path)
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--dalvik-cache", action="store_true")
    modes.add_argument("--memfd", action="store_true")
    modes.add_argument("--sf-gpu-wait", action="store_true")
    modes.add_argument("--audio-usb", action="store_true")
    modes.add_argument("--qti-perf", action="store_true")
    modes.add_argument("--sf-uniskia-wait", action="store_true")
    modes.add_argument("--webview-memfd", type=Path, metavar="LIBCUTILS_SO")
    args = parser.parse_args()
    stage(args.source, args.output, args.dalvik_cache, args.memfd, args.sf_gpu_wait, args.audio_usb,
          args.qti_perf, args.sf_uniskia_wait, args.webview_memfd)
