"""Build an enforcing ODM candidate to verify the scoped IPsec service lookup."""

import runpy
import subprocess
import sys
from pathlib import Path


HERE = Path(__file__).resolve().parent
STAGING = runpy.run_path(str(HERE / "stage-ims-modem-channel.py"))
ODM_SHA = "d15203d70113e62f1ab2e7c264358f53b7fe5f3e9a78910c99c70ce12336bd6c"


def verify(compiled):
    STAGING["verify_policy"](compiled)
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    ipsec = "u:object_r:ipsec_service:s0"
    rild = "u:r:rild:s0"
    checks = (
        ("ipsec-find", ims, ipsec, "service_manager", "find", "allowed"),
        ("ipsec-add", ims, ipsec, "service_manager", "add", "denied"),
        ("legacy-rild-connect", ims, rild, "unix_stream_socket", "connectto", "denied"),
    )
    query = "".join("permit\t" + "\t".join(row[:-1]) + "\n" for row in checks)
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    result = subprocess.run([checker, compiled], input=query, text=True,
                            capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {row[0]: row[-1] for row in checks}:
        raise ValueError(f"Unexpected IPsec SELinux access decisions:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    source, output = map(Path, sys.argv[1:3])
    output.mkdir(exist_ok=False)
    STAGING["STARTUP"]["build_odm"](source, ODM_SHA, HERE / "ims-ipsec-lookup.cil", output, verify,
                                   reproduce_baseline=True)
