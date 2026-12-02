#!/usr/bin/env python3
"""Audit declared ARM32 ELF dependencies against exact stock and candidate files."""

import argparse
from collections import deque
from functools import lru_cache
import json
from pathlib import Path
import re
import subprocess


NEEDED = re.compile(r"\(NEEDED\).*?\[([^\]]+)\]")
VERSION_FILE = re.compile(r"\bFile:\s+(\S+)\s+Cnt:")
VERSION_NAME = re.compile(r"\bName:\s+(\S+)\s+Flags:\s+\S+\s+Version:\s+(\d+)")
SYMBOL_ROW = re.compile(
    r"^[ \t]*\d+:[ \t]+\S+[ \t]+\S+[ \t]+(?:<OS specific>:[ \t]+\d+|\S+)"
    r"[ \t]+(\S+)[ \t]+(\S+)[ \t]+(\S+)[ \t]+(\S+)(?:[ \t]+\((\d+)\))?",
    re.MULTILINE,
)
BIONIC = {"libc.so", "libdl.so", "libm.so", "libdl_android.so"}


def is_arm32(path):
    if not path.is_file() or path.is_symlink():
        return False
    with path.open("rb") as binary:
        header = binary.read(20)
    return header[:6] == b"\x7fELF\x01\x01" and header[18:20] == b"\x28\x00"


@lru_cache(maxsize=None)
def inspect(path):
    result = subprocess.run(
        ["readelf", "-W", "-l", "-d", "--dyn-syms", "-V", path],
        check=True, capture_output=True, text=True,
    ).stdout
    versions = {}
    needed_from = None
    for line in result.splitlines():
        if found := VERSION_FILE.search(line):
            needed_from = found[1]
        if needed_from and (found := VERSION_NAME.search(line)):
            versions[int(found[2])] = (needed_from, found[1])
    imports = []
    exports = set()
    for binding, visibility, index, qualified_name, version_index in SYMBOL_ROW.findall(result):
        name, separator, version = qualified_name.replace("@@", "@", 1).partition("@")
        if index == "UND" and binding != "WEAK" and version_index:
            record = versions.get(int(version_index))
            if record and record[0] in BIONIC and record[1] == version:
                imports.append((record[0], name, version))
        elif index != "UND" and binding in {"GLOBAL", "WEAK", "UNIQUE"} and visibility in {"DEFAULT", "PROTECTED"}:
            exports.add((name, version if separator else ""))
    interpreter = re.search(r"Requesting program interpreter:\s*([^\]]+)\]", result)
    return {
        "interpreter": interpreter[1] if interpreter else None,
        "needed": NEEDED.findall(result),
        "bionic_imports": sorted(set(imports)),
        "exports": exports,
    }


def providers(root):
    return {path.name: path for path in sorted(root.iterdir()) if is_arm32(path)}


def audit(inputs, platform=None):
    stock_lib = providers(inputs / "stock/lib")
    vndk_lib = providers(inputs / "vndk/lib")
    platform_lib = providers(platform) if platform else {}
    bionic_lib = providers(inputs / "prior/lib/bionic")
    seen = {}
    roots = [path for path in sorted((inputs / "stock/bin").rglob("*")) if is_arm32(path)]
    name_misses = []
    symbol_misses = []
    pending = deque(("vendor", executable) for executable in roots)
    search = {
        "vendor": (("vendor", stock_lib), ("vndk", vndk_lib), ("platform", platform_lib)),
        "vndk": (("vndk", vndk_lib), ("platform", platform_lib), ("vendor", stock_lib)),
        "platform": (("platform", platform_lib), ("vndk", vndk_lib)),
        "runtime": (("platform", platform_lib), ("vndk", vndk_lib)),
    }

    def display(path):
        return path.relative_to(inputs).as_posix() if path.is_relative_to(inputs) else f"platform/{path.name}"

    while pending:
        namespace, consumer = pending.popleft()
        if consumer in seen:
            continue
        details = inspect(consumer)
        dependencies = {}
        for library in details["needed"]:
            chosen = ("runtime", bionic_lib[library]) if library in bionic_lib else None
            if chosen is None:
                chosen = next(((group, libs[library]) for group, libs in search[namespace] if library in libs), None)
            if chosen is None:
                name_misses.append({"library": library, "consumer": display(consumer)})
            else:
                dependencies[library] = display(chosen[1])
                pending.append(chosen)
        for library, symbol, version in details["bionic_imports"]:
            if library not in bionic_lib or (symbol, version) not in inspect(bionic_lib[library])["exports"]:
                symbol_misses.append({"consumer": display(consumer), "library": library, "symbol": symbol, "version": version})
        seen[consumer] = {
            "source": namespace,
            "interpreter": details["interpreter"],
            "libraries": dependencies,
            "versioned_bionic_import_count": len(details["bionic_imports"]),
        }
    if len(roots) != 6:
        raise ValueError(f"Expected six measured stock ARM32 executables, found {len(roots)}")
    return {
        "scope": "Static checks of ELF DT_NEEDED and non-weak versioned Bionic imports. The linker namespace activation, binder, device services, dlopen and network behavior require separate validation.",
        "executables": [display(path) for path in roots],
        "checked_elfs": {display(path): details for path, details in seen.items()},
        "unresolved_shared_objects": name_misses,
        "unresolved_bionic_imports": symbol_misses,
    }


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("inputs", type=Path)
    parser.add_argument("report", type=Path)
    parser.add_argument("--platform-lib", type=Path)
    args = parser.parse_args()
    result = audit(args.inputs, args.platform_lib)
    args.report.write_text(json.dumps(result, indent=2) + "\n", encoding="utf-8")
    print(f"Analyzed {len(result['checked_elfs'])} ARM32 files")
    print(f"Unresolved SONAMEs: {len(result['unresolved_shared_objects'])}")
    print(f"Unresolved versioned Bionic imports: {len(result['unresolved_bionic_imports'])}")


if __name__ == "__main__":
    main()
