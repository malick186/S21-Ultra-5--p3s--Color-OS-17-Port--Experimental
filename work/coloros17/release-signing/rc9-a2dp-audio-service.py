#!/usr/bin/env python3
"""Add the RC9 provider interposer as the stock Audio HAL's first dependency."""

from hashlib import sha256
import struct


SERVICE = "/bin/hw/android.hardware.audio.service"
SERVICE_SHA = "b97f3188683dc57f07548a60b48c40fe6de3fca4b40e2196bc14d5c843915adf"
HELPER = "libp3sbt.so"


def replace_first_dependency(service):
    if service[:7] != b"\x7fELF\x01\x01\x01" or sha256(service).hexdigest() != SERVICE_SHA:
        raise ValueError("Expected the measured Samsung ARM32 Audio HAL")
    header_offset, = struct.unpack_from("<I", service, 0x1c)
    header_size, header_count = struct.unpack_from("<HH", service, 0x2a)
    if header_size != 32:
        raise ValueError("Unexpected ARM32 program-header layout")
    headers = [struct.unpack_from("<8I", service, header_offset + index * header_size)
               for index in range(header_count)]
    dynamic, = [entry for entry in headers if entry[0] == 2]
    table = [struct.unpack_from("<2I", service, offset)
             for offset in range(dynamic[1], dynamic[1] + dynamic[4], 8)]
    strings, = [value for tag, value in table if tag == 5]
    load, = [entry for entry in headers if entry[0] == 1 and entry[2] <= strings < entry[2] + entry[4]]
    first_needed = next(value for tag, value in table if tag == 1)
    name_offset = load[1] + strings - load[2] + first_needed
    original = b"libcutils.so\0"
    if service[name_offset:name_offset + len(original)] != original:
        raise ValueError("The first Samsung Audio HAL dependency changed")
    updated = (HELPER.encode() + b"\0").ljust(len(original), b"\0")
    return service[:name_offset] + updated + service[name_offset + len(original):]
