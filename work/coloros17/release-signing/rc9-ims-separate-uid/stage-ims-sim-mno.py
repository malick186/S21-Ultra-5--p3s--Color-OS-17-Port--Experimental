"""Label the exact per-slot Samsung IMS MNO keys and owner-sign the update."""

import runpy
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
PUBLICATION = runpy.run_path(str(HERE / "stage-epdg-system-publication.py"))
STAGING = PUBLICATION["STAGING"]
STARTUP = STAGING["STARTUP"]
SYSTEM = STAGING["SYSTEM"]
BASE = {
    "system": "7ed846daa65079039c014b84d63dc2ed91173391adbb1800dac87f98e16f1cd6",
    "odm": "a8c081744ebb85ee695a6168694852c527ca7bca11263c49e3d0e3d157842cc5",
}
CONTEXTS = Path("system/etc/selinux/plat_property_contexts")
CONTEXTS_SHA = "5da6a5601b5e1d316f24648540794e1f7b7a1ba0ae90125236af8af4ed50fe52"
KEYS = (b"sys.smf.mnoname0", b"sys.smf.mnoname1")
PROPERTY_TYPE = "u:object_r:p3s_ims_sim_mno_prop:s0"


def stage_system(source, output, baseline=BASE, contexts_sha=CONTEXTS_SHA,
                 keys=KEYS, property_type=PROPERTY_TYPE, value_type=b"string"):
    def replace(root):
        path = root / CONTEXTS
        if SYSTEM["digest"](path) != contexts_sha:
            raise ValueError("Unexpected baseline platform property contexts")
        original = path.read_bytes()
        existing = {line.split()[0] for line in original.splitlines() if line.strip()}
        if existing.intersection(keys):
            raise ValueError("A requested IMS property already has an exact context entry")
        entries = b"".join(key + b" " + property_type.encode() + b" exact " + value_type + b"\n" for key in keys)
        return {CONTEXTS: original.rstrip(b"\n") + b"\n" + entries}

    SYSTEM["stage"](source, None, output / "system.img", prepare_replacements=replace,
                    source_sha256=baseline["system"], source_telephony_sha256=STARTUP["BASE"]["TELEPHONY"])


def verify_policy(compiled):
    STAGING["verify_policy"](compiled)
    PUBLICATION["verify_policy"](compiled)
    verify_property(compiled, PROPERTY_TYPE, "mno")


def verify_property(compiled, property_type, label):
    checker = HERE.parent.parent / "policy-release/runtime-audit/query-policy"
    ims = "u:r:p3s_samsung_ims:s0:c154,c257,c512,c768"
    epdg = "u:r:p3s_samsung_epdg:s0:c130,c257,c512,c768"
    cases = (
        (f"ims-{label}-set", ims, "property_service", "set", "allowed"),
        (f"ims-{label}-read", ims, "file", "read", "allowed"),
        (f"epdg-{label}-set", epdg, "property_service", "set", "denied"),
        (f"shell-{label}-set", "u:r:shell:s0", "property_service", "set", "denied"),
    )
    request = "".join(f"permit\t{name}\t{domain}\t{property_type}\t{cls}\t{perm}\n"
                      for name, domain, cls, perm, _ in cases)
    result = subprocess.run([checker, compiled], input=request, text=True,
                            capture_output=True, check=True).stdout
    if dict(line.split("\t")[:2] for line in result.splitlines()) != {case[0]: case[-1] for case in cases}:
        raise ValueError(f"Unexpected {label} property policy:\n{result}")
    print(result, end="", flush=True)


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    output = release / "sim-mno-property-images"
    output.mkdir(exist_ok=True)
    sources = {"system": release / "floating-feature-images/system.img",
               "odm": release / "epdg-system-publication-images/odm.img"}
    if phase == "system":
        stage_system(sources[phase], output)
    elif phase == "odm":
        STARTUP["build_odm"](sources[phase], BASE[phase], HERE / "ims-sim-mno-properties.cil", output, verify_policy)
    elif phase == "package":
        STAGING["package"](release, sources, output, BASE, "sim-mno-property")
    else:
        raise ValueError(f"Unknown stage {phase}")
