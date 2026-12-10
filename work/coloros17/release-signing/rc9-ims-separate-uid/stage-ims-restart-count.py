"""Label the IMS restart-count property and build the signed RC9 update."""

import runpy
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
MNO = runpy.run_path(str(HERE / "stage-ims-sim-mno.py"))
BASE = {
    "system": "1e9cddb5680f4ead203a1f8c4c730036e7f8a6ef68f40c1e334326c7bde9da68",
    "odm": "e37e94d52f3f110adc95fb74fc8eef8ebeebae6e7e9ba2dbd366263dcbf037e7",
}
CONTEXTS_SHA = "fbddaff251cb204366dc7c54e6dcbc789fa83426b0d7050c1257d23470750d5c"
PROPERTY_TYPE = "u:object_r:p3s_ims_restart_count_prop:s0"


def verify_policy(compiled):
    MNO["verify_policy"](compiled)
    MNO["verify_property"](compiled, PROPERTY_TYPE, "restart-count")


if __name__ == "__main__":
    phase, directory = sys.argv[1:]
    release = Path(directory)
    output = release / "restart-count-images"
    output.mkdir(exist_ok=True)
    sources = {part: release / "sim-mno-property-images" / f"{part}.img" for part in BASE}
    if phase == "system":
        MNO["stage_system"](sources[phase], output, BASE, CONTEXTS_SHA,
                            (b"sys.ims.restart.count",), PROPERTY_TYPE, b"int")
    elif phase == "odm":
        MNO["STARTUP"]["build_odm"](sources[phase], BASE[phase], HERE / "ims-restart-count-property.cil",
                                    output, verify_policy)
    elif phase == "package":
        MNO["STAGING"]["package"](release, sources, output, BASE, "restart-count")
    else:
        raise ValueError(f"Unknown stage {phase}")
