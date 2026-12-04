#!/usr/bin/env python3
"""Stage the verified Phone Manager performance-HAL fallback on the RC9 v2 System."""

import argparse
from hashlib import sha256
from pathlib import Path
import runpy


SOURCE_SYSTEM = "b0d8888a4d0a4cdb20601297b6050b08f250892d5570bcd8053e732ce7204c6b"
SOURCE_TELEPHONY = "55c3923577a69f2e17395059008d3d8f3e279372cbaeaba3ca91baddce90b303"
SOURCE_FRAMEWORK = "33b57c1750189a76a58ed00563fa5fa7bfe7860187055754fc32ad32b7db89dc"
PATCHED_FRAMEWORK = "49fb44f6a9fac3e046055db9b843381e154bbf13dd79197710bb9bc79f68e341"
PATCHED_METADATA = "31438af885be0699fde47dfbcf48502dc1752a165dcb650a7ba2cc67fb53a92b"
FRAMEWORK = Path("system/framework/framework.jar")
METADATA = FRAMEWORK.with_suffix(".jar.fsv_meta")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ("original", "framework", "metadata", "output"):
        parser.add_argument(f"--{option}", type=Path, required=True)
    args = parser.parse_args()
    tools = runpy.run_path(str(Path(__file__).with_name("stage-rc9-exynos-telephony.py")))
    framework = args.framework.read_bytes()
    metadata = args.metadata.read_bytes()
    if (sha256(framework).hexdigest() != PATCHED_FRAMEWORK
            or sha256(metadata).hexdigest() != PATCHED_METADATA
            or tools["verity_metadata"](framework) != metadata):
        raise ValueError("The tested framework and its integrity metadata must match")

    def prepare_replacements(system):
        original = (system / FRAMEWORK).read_bytes()
        if sha256(original).hexdigest() != SOURCE_FRAMEWORK:
            raise ValueError("Source System does not contain the original RC9 framework")
        if tools["verity_metadata"](original) != (system / METADATA).read_bytes():
            raise ValueError("Source framework integrity metadata does not match")
        return {FRAMEWORK: framework, METADATA: metadata}

    tools["stage"](args.original, None, args.output, prepare_replacements=prepare_replacements,
                   source_sha256=SOURCE_SYSTEM, source_telephony_sha256=SOURCE_TELEPHONY)


if __name__ == "__main__":
    main()
