#!/usr/bin/env python3
"""Inspect the exact stock C2 bootloader for Download Mode text evidence."""

import hashlib
import json
from pathlib import Path
import re
import shutil
import struct
import subprocess
import tarfile
import tempfile


project = Path(__file__).resolve().parent.parent
archive, = (project / "firmware/stock/verified").glob("BL_G998BXXSJHZC2*.tar.md5")
with tarfile.open(archive, mode="r:") as firmware:
    member, = [part for part in firmware.getmembers() if Path(part.name).name in ("sboot.bin", "sboot.bin.lz4")]
    raw = firmware.extractfile(member).read()
if member.name.endswith(".lz4"):
    raw = subprocess.check_output(["lz4", "-dc"], input=raw)

patterns = re.compile(rb"cause\s*:|DEBUG_VBMETA|public key used to sign|download(?:ing)? mode|kernel panic", re.I)
strings = [{"offset": found.start(), "text": found.group().decode()}
           for found in re.finditer(rb"[ -~]{6,170}", raw) if patterns.search(found.group())]

cause, = (item["offset"] for item in strings if item["text"] == "Cause: %s")
references = []
for offset, (instruction,) in enumerate(struct.iter_unpack("<I", raw)):
    if instruction & 0x9f000000 != 0x90000000:
        continue
    pc = offset * 4
    immediate = ((instruction >> 5) & 0x7ffff) << 2 | ((instruction >> 29) & 3)
    if immediate & (1 << 20):
        immediate -= 1 << 21
    page = (pc & ~4095) + (immediate << 12)
    if page != cause & ~4095:
        continue
    register = instruction & 31
    for next_pc in range(pc + 4, min(pc + 32, len(raw)), 4):
        following, = struct.unpack_from("<I", raw, next_pc)
        if (following & 0xffc00000 == 0x91000000 and (following >> 5) & 31 == register
                and (following >> 10) & 4095 == cause & 4095):
            references.append([pc, next_pc])
            break
result = {
    "model": "SM-G998B", "stock_bootloader": "G998BXXSJHZC2", "archive_member": member.name,
    "member_bytes": len(raw), "member_sha256": hashlib.sha256(raw).hexdigest(), "matching_strings": strings,
    "flat_arm64_cause_format_reference_candidates": references,
    "scope": "Static text from the exact stock bootloader. It cannot associate a screen with an executed code path.",
}
objdump = shutil.which("aarch64-linux-gnu-objdump")
if objdump and len(references) == 1:
    pc = references[0][0]
    with tempfile.NamedTemporaryFile(prefix="p3s-c2-sboot-") as scratch:
        scratch.write(raw)
        scratch.flush()
        result["cause_reference_instruction_window"] = subprocess.check_output(
            [objdump, "-D", "-b", "binary", "-m", "aarch64", f"--start-address={pc - 64}",
             f"--stop-address={pc + 88}", scratch.name], text=True,
        ).split("<.data>:")[-1].strip().splitlines()
print(json.dumps(result, indent=2))
