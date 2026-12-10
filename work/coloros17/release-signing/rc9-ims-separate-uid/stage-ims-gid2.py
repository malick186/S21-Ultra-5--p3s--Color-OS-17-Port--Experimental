"""Use RC9's real subscription-scoped GID2 API in the Samsung IMS runtime."""

import re
import runpy
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIM_READY = runpy.run_path(str(HERE / "stage-ims-sim-ready.py"))
EPDG = SIM_READY["EPDG"]
COMPAT = SIM_READY["COMPAT"]


def edit(tree):
    telephony = tree / "com/sec/internal/helper/os/TelephonyManagerWrapper.smali"
    code = telephony.read_text()
    method, = re.finditer(r"(?ms)^\.method public getGid2\(I\)Ljava/lang/String;\n.*?^\.end method$", code)
    old_manager = "invoke-direct {p0}, Lcom/sec/internal/helper/os/TelephonyManagerWrapper;->getTelephonyManager()"
    old_get = "invoke-virtual {v0, p1}, Landroid/telephony/TelephonyManager;->getGroupIdLevel2(I)"
    if method[0].count(old_manager) != 1 or method[0].count(old_get) != 1:
        raise ValueError("Unexpected GID2 API call")
    update = method[0].replace(old_manager, old_manager.replace("{p0}", "{p0, p1}").replace("Manager()", "Manager(I)"))
    update = update.replace(old_get, "invoke-virtual {v0}, Landroid/telephony/TelephonyManager;->getGroupIdLevel2()")
    telephony.write_text(code[:method.start()] + update + code[method.end():])

    # The property mirrors an already computed capability for Samsung consumers.
    # Keep reporting available and enabled capabilities through the normal IMS callbacks.
    registry = tree / "com/sec/internal/ims/core/RegistrationUtils.smali"
    code = registry.read_text()
    method, = re.finditer(r"(?ms)^\.method static setVoLTESupportProperty\(ZI\)V\n.*?^\.end method$", code)
    pattern = r"Landroid/os/SemSystemProperties;->set\(Ljava/lang/String;Ljava/lang/String;\)V"
    update, count = re.subn(pattern, f"{COMPAT}->publishMmTelProperty(Ljava/lang/String;Ljava/lang/String;)V", method[0])
    if count != 1 or "persist.sys.ims.supportmmtel" not in method[0]:
        raise ValueError("Unexpected MmTel property writer")
    registry.write_text(code[:method.start()] + update + code[method.end():])

    compat = tree / (COMPAT[1:-1] + ".smali")
    prop = (HERE / "ims-mmtel-property-method.smali").read_text().strip()
    code = compat.read_text()
    marker = "\n.method public static semVersion()I"
    if code.count(marker) != 1:
        raise ValueError("Missing compatibility class insertion point")
    compat.write_text(code.replace(marker, "\n" + prop + "\n" + marker))

    # Both senders already return false when Samsung's HQM transport is absent.
    # Check for its absence before resolving the vendor-only class.
    for name, register in (("diagnosis/ImsLogAgent", "v1"), ("updater/util/HqmLogSender", "v0")):
        path = tree / f"com/sec/internal/ims/{name}.smali"
        code = path.read_text()
        method, = re.finditer(r"(?ms)^\.method (?:private|protected) sendLogToHqmManager\([^\n]+\n.*?^\.end method$", code)
        cast = f"    check-cast {register}, Landroid/os/SemHqmManager;\n\n"
        guard = f"    if-nez {register}, :cond_0"
        branch = "    :cond_0\n"
        if any(method[0].count(anchor) != 1 for anchor in (cast, guard, branch)):
            raise ValueError(f"Unexpected HQM transport check in {name}")
        updated = method[0].replace(cast, "").replace(branch, branch + cast)
        path.write_text(code[:method.start()] + updated + code[method.end():])


if __name__ == "__main__":
    source, destination = map(Path, sys.argv[1:])
    with tempfile.TemporaryDirectory(prefix="p3s-ims-gid2-") as folder:
        work = Path(folder)
        apk = EPDG["APKS"]["patch_apk"]("imsservice", source, SIM_READY["TARGET_SHA"], work,
                                       lambda blob, scratch: EPDG["rewrite_dex"](blob, scratch, edit),
                                       permission="android.permission.READ_PRECISE_PHONE_STATE")
        with destination.open("xb") as out:
            out.write(apk)
