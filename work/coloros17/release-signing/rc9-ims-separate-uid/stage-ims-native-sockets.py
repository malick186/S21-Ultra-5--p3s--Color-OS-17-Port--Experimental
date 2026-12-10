"""Point the pinned RC9 Samsung IMS engine at its Exynos vendor radio sockets."""

import hashlib
import struct
import sys
from pathlib import Path


BASELINE = "4332bb29481db7f67d0c369d65a15592be53afc0201604189fa620827c0161fe"
PROGRAM_HEADER = struct.Struct("<IIQQQQQQ")
CALL_SITES = (
    (0x8BB870, (0xD0FFC700, 0x911F6000), 0x19D7D8, b"Multiclient\0"),
    (0x8BC7BC, (0xD0FFC6E0, 0x9102B000), 0x19A0AC, b"Multiclient2\0"),
)


def load_address(pc, target):
    pages = ((target & ~0xFFF) - (pc & ~0xFFF)) // 4096
    if not -(1 << 20) <= pages < (1 << 20):
        raise ValueError("The socket name lies outside ADRP range")
    immediate = pages & 0x1FFFFF
    adrp_x0 = 0x90000000 | ((immediate & 3) << 29) | ((immediate >> 2) << 5)
    add_x0 = 0x91000000 | ((target & 0xFFF) << 10)
    return adrp_x0, add_x0


def patch(original):
    if hashlib.sha256(original).hexdigest() != BASELINE:
        raise ValueError("Unexpected RC9 native IMS engine")
    header_start = struct.unpack_from("<Q", original, 32)[0]
    header_size, header_count = struct.unpack_from("<HH", original, 54)
    if header_size != PROGRAM_HEADER.size:
        raise ValueError("Unexpected ELF program header size")
    headers = [(offset, PROGRAM_HEADER.unpack_from(original, offset))
               for offset in range(header_start, header_start + header_size * header_count, header_size)]
    read_only_offset, read_only = next((offset, h) for offset, h in headers if h[:4] == (1, 4, 0, 0))
    executable = next(h for _, h in headers if h[:2] == (1, 5))
    end = read_only[5]
    names = b"".join(b"VND_" + name for _, _, _, name in CALL_SITES)
    if (end != read_only[6] or executable[2] != executable[3]
            or end + len(names) > executable[2]
            or original[end:end + len(names)] != bytes(len(names))):
        raise ValueError("Expected read-only ELF alignment padding is unavailable")

    output = bytearray(original)
    output[end:end + len(names)] = names
    struct.pack_into("<QQ", output, read_only_offset + 32, end + len(names), end + len(names))
    target = end
    for address, instructions, old_address, old_name in CALL_SITES:
        if (struct.unpack_from("<II", original, address) != instructions
                or original[old_address:old_address + len(old_name)] != old_name
                or not executable[2] <= address < executable[2] + executable[5] - 8):
            raise ValueError("Unexpected Exynos socket call site")
        struct.pack_into("<II", output, address, *load_address(address, target))
        target += len(b"VND_" + old_name)
    return output


if __name__ == "__main__":
    source, destination = map(Path, sys.argv[1:3])
    output = patch(source.read_bytes())
    with destination.open("xb") as handle:
        handle.write(output)
    print(hashlib.sha256(output).hexdigest())
