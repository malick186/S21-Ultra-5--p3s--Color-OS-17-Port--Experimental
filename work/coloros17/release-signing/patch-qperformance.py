#!/usr/bin/env python3
"""Return unavailable for Qualcomm feedback on the Exynos launch path."""

import io
import struct
from hashlib import sha1, sha256
from zipfile import ZIP_STORED, ZipFile
from zlib import adler32, crc32


JAR_PATH = "/system/framework/QPerformance.jar"
JAR_SHA = "ca0fe77f880b7c80aeec0ae7bffb1ec3a81175be503ed682130d5f6dab634ad4"
CALLBACK = b"Lcom/qualcomm/qti/Performance$SendGameLaunchBroadcast;"
FEEDBACK_CALL_OFFSET = 25 * 2
FEEDBACK_CALL = struct.pack("<4H", 0x306e, 0x00b8, 0x0231, 0x010a)
# const/4 v1, -1, followed by three nop instructions.
FEEDBACK_UNAVAILABLE = struct.pack("<4H", 0xf112, 0, 0, 0)


def callback_code(dex):
    def u32(offset):
        return struct.unpack_from("<I", dex, offset)[0]

    def uleb(offset):
        value = 0
        for shift in range(0, 35, 7):
            octet = dex[offset]
            offset += 1
            value |= (octet & 127) << shift
            if octet < 128:
                return value, offset
        raise ValueError("Invalid DEX ULEB128")

    def string(index):
        _, offset = uleb(u32(u32(60) + index * 4))
        return dex[offset:dex.index(0, offset)]

    def type_name(index):
        return string(u32(u32(68) + index * 4))

    classes = (u32(100) + i * 32 for i in range(u32(96)))
    item, = [offset for offset in classes if type_name(u32(offset)) == CALLBACK]
    offset = u32(item + 24)
    counts = []
    for _ in range(4):
        count, offset = uleb(offset)
        counts.append(count)
    for _ in range(sum(counts[:2]) * 2):
        _, offset = uleb(offset)
    callbacks = []
    for count in counts[2:]:
        index = 0
        for _ in range(count):
            delta, offset = uleb(offset)
            _, offset = uleb(offset)
            code, offset = uleb(offset)
            index += delta
            _, proto, name = struct.unpack_from("<HHI", dex, u32(92) + index * 8)
            proto_offset = u32(76) + proto * 12
            if string(name) == b"run" and type_name(u32(proto_offset + 4)) == b"V" and u32(proto_offset + 8) == 0:
                callbacks.append(code)
    code, = callbacks
    registers, inputs, _, tries, _, units = struct.unpack_from("<HHHHII", dex, code)
    if not code or inputs != 1 or not registers or units < 2:
        raise ValueError(f"Unexpected Runnable.run() code layout: {code}, {registers}, {inputs}, {tries}, {units}")
    return code + 16, units * 2


def patch_jar(original):
    if sha256(original).hexdigest() != JAR_SHA:
        raise ValueError("Expected the exact QPerformance JAR pulled from the phone")
    with ZipFile(io.BytesIO(original)) as archive:
        info = archive.getinfo("classes.dex")
        dex = bytearray(archive.read(info))
        central = archive.start_dir
    if (info.compress_type != ZIP_STORED or info.flag_bits & 8
            or dex[:4] != b"dex\n" or sha1(dex[32:]).digest() != dex[12:32]
            or adler32(dex[12:]) != struct.unpack_from("<I", dex, 8)[0]):
        raise ValueError("Unexpected JAR or DEX integrity layout")
    start, length = callback_code(dex)
    offset = start + FEEDBACK_CALL_OFFSET
    end = offset + len(FEEDBACK_CALL)
    if end > start + length or dex[offset:end] != FEEDBACK_CALL:
        raise ValueError("Expected the exact feedback call and result register")
    # Preserve the callback's locking, extras, dispatch, and exception table.
    dex[offset:end] = FEEDBACK_UNAVAILABLE
    dex[12:32] = sha1(dex[32:]).digest()
    struct.pack_into("<I", dex, 8, adler32(dex[12:]))

    result = bytearray(original)
    name_length, extra_length = struct.unpack_from("<HH", original, info.header_offset + 26)
    payload = info.header_offset + 30 + name_length + extra_length
    if len(dex) != info.file_size:
        raise ValueError("DEX must retain the exact stored length")
    while original[central:central + 4] == b"PK\x01\x02":
        n, x, c = struct.unpack_from("<HHH", original, central + 28)
        if original[central + 46:central + 46 + n] == b"classes.dex":
            break
        central += 46 + n + x + c
    else:
        raise ValueError("Missing DEX central-directory record")
    struct.pack_into("<I", result, info.header_offset + 14, crc32(dex))
    struct.pack_into("<I", result, central + 16, crc32(dex))
    result[payload:payload + len(dex)] = dex
    with ZipFile(io.BytesIO(result)) as archive:
        if archive.testzip() or archive.read("classes.dex") != dex:
            raise ValueError("Patched JAR failed ZIP readback")
    return bytes(result)
