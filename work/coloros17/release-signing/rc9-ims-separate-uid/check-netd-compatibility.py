"""Check that an ePDG port extends RC9's Java and native netd interfaces."""

import argparse
import json
from pathlib import Path
import re


EPDG_METHODS = {
    "enableEpdg", "disableEpdg", "setEpdgInterfaceDropRule",
    "updateDefaultGatewayForEpdg", "disableDAD", "setAutoConf",
}
OEM_EPDG_EXPORTS = {"modifyEpdg", "setEpdgInterfaceDropRule"}
TRANSACTION = re.compile(r"\bTRANSACTION_(\w+):I\s*=\s*(0x[0-9a-fA-F]+|\d+)\s*$")


def transactions(path):
    rows = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        match = TRANSACTION.search(line)
        if match:
            name, value = match.groups()
            number = int(value, 0)
            if number in rows or name in rows.values():
                raise ValueError(f"Duplicate Binder transaction in {path}: {line}")
            rows[number] = name
    if not {"registerObserver", "unregisterObserver", "setInterfaceUp"} <= set(rows.values()):
        raise ValueError(f"Input does not contain an identifiable transaction table: {path}")
    return rows


def symbols(path):
    entries = set(path.read_text(encoding="utf-8").splitlines())
    if not entries or not any("BnOemNetd" in entry for entry in entries):
        raise ValueError(f"Input is not an OEM netd export table: {path}")
    return entries


def audit(baseline_stub, candidate_stub, baseline_oem, candidate_oem):
    baseline, candidate = map(transactions, (baseline_stub, candidate_stub))
    initial_exports, exports = map(symbols, (baseline_oem, candidate_oem))
    mismatches = [
        {"code": f"0x{code:x}", "rc9": name, "candidate": candidate.get(code)}
        for code, name in sorted(baseline.items()) if candidate.get(code) != name
    ]
    missing_methods = sorted(EPDG_METHODS - set(candidate.values()))
    lost_exports = sorted(initial_exports - exports)
    missing_epdg_exports = sorted(
        method for method in OEM_EPDG_EXPORTS if not any(
            re.search(r"BpOemNetd\d+" + re.escape(method) + r"E", symbol)
            for symbol in exports
        )
    )
    return {
        "compatible_interface": not any((mismatches, missing_methods, lost_exports, missing_epdg_exports)),
        "baseline_transaction_count": len(baseline),
        "candidate_transaction_count": len(candidate),
        "changed_rc9_transactions": mismatches,
        "missing_epdg_methods": missing_methods,
        "lost_rc9_oem_exports": lost_exports,
        "missing_epdg_oem_exports": missing_epdg_exports,
        "native_execution_tested": False,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("baseline_stub", "candidate_stub", "baseline_oem", "candidate_oem"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    result = audit(**vars(args))
    print(json.dumps(result, indent=2))
    raise SystemExit(0 if result["compatible_interface"] else 1)
