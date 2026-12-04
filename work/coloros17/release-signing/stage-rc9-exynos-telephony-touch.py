#!/usr/bin/env python3
"""Stage the RC9 touchscreen fix with the original or corrected telephony JAR."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy


INIT = Path("system/etc/init/hw/init.rc")
JAR_SHA256 = "55c3923577a69f2e17395059008d3d8f3e279372cbaeaba3ca91baddce90b303"
JAR_VERITY_SHA256 = "c189cf9dedf79579072e3f46c8d3cd3bb18a620bcc9e1391da7ef85be905f59e"
RINGTONE_SHA256 = "6ed1bff5a5faee481c9860071d53ff9def00dd51d0fd9704736ac6c19fdc6c75"
RINGTONE = Path("system/media/audio/ringtones/OnePlus_new_feeling.ogg")
TOUCH_INIT = b"""

# RC9 on the SM-G998B relies on its standard input resume path.
on boot && property:ro.boot.em.model=SM-G998B && property:ro.boot.hardware=exynos2100
    write /sys/devices/virtual/sec/tsp/disable_on_doze 0

on property:sys.boot_completed=1 && property:ro.boot.em.model=SM-G998B && property:ro.boot.hardware=exynos2100
    write /sys/devices/virtual/sec/tsp/disable_on_doze 0
"""


def prepare_touch_init(system):
    original = (system / INIT).read_bytes()
    if b"disable_on_doze" in original or b"on late-init" not in original:
        raise ValueError("The original RC9 init configuration does not match the expected state")
    return {INIT: original + TOUCH_INIT}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("original", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    telephony = parser.add_mutually_exclusive_group(required=True)
    telephony.add_argument("--jar", type=Path, help="The verified corrected RC9 telephony JAR")
    telephony.add_argument("--preserve-telephony", action="store_true", help="Use the original telephony files")
    parser.add_argument("--ringtone", type=Path, help="The previously tested RC9 fallback recording")
    stage = runpy.run_path(str(Path(__file__).with_name("stage-rc9-exynos-telephony.py")))["stage"]
    args = parser.parse_args()
    additions = {}
    if args.ringtone:
        audio = args.ringtone.read_bytes()
        if sha256(audio).hexdigest() != RINGTONE_SHA256:
            parser.error("The ringtone does not match the tested fallback recording")
        additions = {path: None for path in reversed(RINGTONE.parents[:3])}
        additions[RINGTONE] = audio
    stage(args.original, args.jar, args.output, prepare_replacements=prepare_touch_init,
          expected_jar=JAR_SHA256, expected_verity=JAR_VERITY_SHA256, additions=additions)


if __name__ == "__main__":
    main()
