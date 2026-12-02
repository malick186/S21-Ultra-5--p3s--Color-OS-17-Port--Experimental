#!/usr/bin/env python3
"""Give the SDK major/minor property the existing public build-property label."""

import re
import sys


def label(contexts):
    sdk = re.compile(rb"^ro\.build\.version\.sdk\s+u:object_r:build_prop:s0\s+exact\s+int[ \t]*$", re.M)
    matches = list(sdk.finditer(contexts))
    if len(matches) != 1 or re.search(rb"^ro\.build\.version\.sdk_full[ \t]", contexts, re.M):
        raise ValueError("Expected one SDK label and no existing SDK-full label")
    end = matches[0].end()
    return contexts[:end] + b"\nro.build.version.sdk_full                 u:object_r:build_prop:s0 exact string" + contexts[end:]


if __name__ == "__main__":
    sys.stdout.buffer.write(label(sys.stdin.buffer.read()))
