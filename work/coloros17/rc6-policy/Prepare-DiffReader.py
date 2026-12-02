#!/usr/bin/env python3
"""Adapt the verified V4 host auditor to report exact additions and removals."""

import argparse
from pathlib import Path


OLD = """            char *description = sepol_av_to_string(policy, cls, removed | added);
            printf("AV\\t%s\\t%s\\t%s\\t%08" PRIx32 "\\t%08" PRIx32 "\\t%s\\n",
                   source, target, class, removed, added, description);
            free(description);"""
NEW = """            char *removed_names = sepol_av_to_string(policy, cls, removed);
            char *added_names = sepol_av_to_string(policy, cls, added);
            if (!removed_names || !added_names)
                fail("Cannot identify a modified permission");
            printf("AV\\t%s\\t%s\\t%s\\t%08" PRIx32 "\\t%08" PRIx32 "\\t%s\\t%s\\n",
                   source, target, class, removed, added, removed_names, added_names);
            free(removed_names);
            free(added_names);"""
SIGNATURE = "    verify_classes(&before, &after);"
GUARD = """    if (!ebitmap_is_empty(&before.permissive_map) || !ebitmap_is_empty(&after.permissive_map))
        fail("Permissive SELinux types were present in the compared policies");
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("baseline", type=Path)
    parser.add_argument("output", type=Path)
    args = parser.parse_args()
    source = args.baseline.read_text(encoding="utf-8")
    if source.count(OLD) != 1 or source.count(SIGNATURE) != 1:
        raise ValueError("V4 diff auditor no longer matches the expected stable source")
    with args.output.open("x", encoding="utf-8") as out:
        out.write(source.replace(OLD, NEW).replace(SIGNATURE, GUARD + SIGNATURE))


if __name__ == "__main__":
    main()
