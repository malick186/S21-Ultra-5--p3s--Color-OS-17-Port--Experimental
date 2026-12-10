"""Recover an unknown IMS mobile RAT from the registered Android WWAN state."""

import re
import runpy
import sys
import tempfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
SIM = runpy.run_path(str(HERE / "stage-ims-sim-ready.py"))
EPDG = SIM["EPDG"]
COMPAT = SIM["COMPAT"]
BASE = "2ac4ef79717fbaa13fc64368e238e6ce30c7d47ef413a57cee86b2d2aef48996"


def edit(tree, scratch, diagnose=False):
    if diagnose:
        manager = tree / "com/sec/internal/ims/core/handler/secims/ResipRegistrationManager.smali"
        code = manager.read_text()
        begin = "    .line 980\n"
        checked = "    .line 981\n"
        result = "    invoke-virtual {v5}, Lcom/sec/internal/ims/core/handler/secims/UserAgent;->create()I"
        if any(code.count(mark) != 1 for mark in (begin, checked, result)):
            raise ValueError("Unexpected SIP agent creation flow")
        code = code.replace(begin, f"    invoke-static {{}}, {COMPAT}->logAgentEntry()V\n\n" + begin)
        code = code.replace(checked, f"    invoke-static {{v2}}, {COMPAT}->logPaniPresence(Ljava/lang/String;)V\n\n" + checked)
        code = code.replace(result, result + f"\n\n    move-result v2\n\n    invoke-static {{v2}}, {COMPAT}->logAgentResult(I)V")
        manager.write_text(code)
        core = tree / "com/sec/internal/ims/core/RegistrationManagerInternal.smali"
        code = core.read_text()
        method, = re.finditer(r"(?ms)^\.method protected registerInternal\([^\n]+\n.*?^\.end method$", code)
        traced = method[0]
        for line, name in ((1242, "logRegisterSettings"), (1249, "logRegisterPreflight"),
                           (1254, "logRegisterIdentity"), (1257, "logRegisterInstance")):
            anchor = f"    .line {line}\n"
            if line in (1242, 1249):
                anchor += "    :goto_0\n" if line == 1242 else "    :cond_5\n"
            if traced.count(anchor) != 1:
                raise ValueError(f"Unexpected registration marker {line}")
            traced = traced.replace(anchor, anchor + f"    invoke-static {{}}, {COMPAT}->{name}()V\n\n")
        core.write_text(code[:method.start()] + traced + code[method.end():])

    # RC9 SettingsProvider exposes the value, but omits Samsung's provenance column.
    settings = tree / "com/sec/internal/constants/ims/ImsConstants$SystemSettings$SettingsItem.smali"
    code = settings.read_text()
    method, = re.finditer(r"(?ms)^\.method public get\(Landroid/content/Context;I\)I\n.*?^\.end method$", code)
    start = method[0].index("    invoke-static {}, Lcom/sec/ims/util/DeviceCategory;->isWearable()Z")
    end = method[0].index("    :goto_1\n", start) + len("    :goto_1\n")
    projection = (
        "    const/4 v3, 0x0\n\n"
        "    const/4 v4, 0x1\n\n"
        '    const-string/jumbo v5, "package"\n\n'
        '    const-string/jumbo v6, "value"\n\n'
        "    new-array v9, v4, [Ljava/lang/String;\n\n"
        "    aput-object v6, v9, v3\n\n"
    )
    revised = method[0][:start] + projection + method[0][end:]
    settings.write_text(code[:method.start()] + revised + code[method.end():])

    manager = tree / "com/sec/internal/ims/core/RegistrationManager.smali"
    code = manager.read_text()
    dtim = ("    invoke-static {v0, p2}, Lcom/sec/ims/extensions/WiFiManagerExt;"
            "->setMaxDtimInSuspendMode(Landroid/content/Context;Z)V")
    if code.count(dtim) != 1:
        raise ValueError("Unexpected optional IMS Wi-Fi power hint")
    manager.write_text(code.replace(dtim, f"    invoke-static {{v0, p2}}, {COMPAT}"
                                    "->setImsWifiPowerHint(Landroid/content/Context;Z)V"))

    adapter = tree / "com/sec/internal/ims/util/SemTelephonyAdapter.smali"
    code = adapter.read_text()
    stub = ("    invoke-static {v0}, Lcom/android/internal/telephony/ISemTelephony$Stub;"
            "->asInterface(Landroid/os/IBinder;)Lcom/android/internal/telephony/ISemTelephony;")
    if code.count(stub) != 1:
        raise ValueError("Unexpected optional Samsung telephony Binder lookup")
    adapter.write_text(code.replace(stub, "    if-eqz v0, :cond_0\n\n" + stub))

    pdn = tree / "com/sec/internal/ims/core/PdnController.smali"
    code = pdn.read_text()
    registration, = re.finditer(r"(?ms)^\.method public registerTelephonyCallback\(I\)V\n.*?^\.end method$", code)
    original = registration[0]
    callback = ("    invoke-interface {v0, p1, p0, v1}, Lcom/sec/internal/helper/os/ITelephonyManager;"
                "->registerTelephonyCallbackForSlot(ILjava/util/concurrent/Executor;Landroid/telephony/TelephonyCallback;)V")
    if original.count(callback) != 1:
        raise ValueError("Unexpected PdnController callback wiring")
    listener = "Lcom/sec/internal/ims/core/PdnServiceStateListener;"
    handler = "Lcom/sec/internal/ims/core/TelephonyCallbackForPdnController;"
    field = f"{handler}->rc9ServiceStateListener:{listener}"
    updated = original.replace(
        callback, callback + f"\n\n    iget-object v1, v1, {field}\n\n" + callback,
    )
    code = code[:registration.start()] + updated + code[registration.end():]
    unregister = ("    invoke-interface {v1, p1, v0}, Lcom/sec/internal/helper/os/ITelephonyManager;"
                  "->unregisterTelephonyCallbackForSlot(ILandroid/telephony/TelephonyCallback;)V")
    if code.count(unregister) != 1:
        raise ValueError("Unexpected PdnController callback cleanup")
    code = code.replace(unregister, unregister + f"\n\n    iget-object v0, v0, {field}\n\n" + unregister)

    # Keep service-state delivery independent of the permission-sensitive cell and precise data listeners.
    handler_path = tree / (handler[1:-1] + ".smali")
    body = handler_path.read_text()
    service_state_interface = ".implements Landroid/telephony/TelephonyCallback$ServiceStateListener;\n"
    field_anchor = ".field mSubId:I\n"
    init_anchor = "    const/4 p1, 0x0\n\n    .line 58\n"
    if any(body.count(mark) != 1 for mark in (service_state_interface, field_anchor, init_anchor)):
        raise ValueError("Unexpected packet data listener definition")
    body = body.replace(service_state_interface, "")
    body = body.replace(field_anchor, f"{field_anchor}\n.field final rc9ServiceStateListener:{listener}\n")
    body = body.replace(init_anchor, f"    new-instance p1, {listener}\n\n"
                        f"    invoke-direct {{p1, p0}}, {listener}-><init>({handler})V\n\n"
                        f"    iput-object p1, p0, {field}\n\n" + init_anchor)
    handler_path.write_text(body)
    cell, = re.finditer(r"(?ms)^\.method public getCurrentCellIdentity\(II\)[^\n]+\n.*?^\.end method$", code)
    condition = "    if-eqz v0, :cond_0"
    if cell[0].count(condition) != 1:
        raise ValueError("Unexpected per-slot cell identity selection")
    # When there is no Samsung phone service, use the existing per-slot ServiceState
    # path. It preserves Android's redaction and never substitutes another slot's cell.
    branch = (
        "    if-nez v0, :cond_2\n\n"
        '    const-string v0, "isemtelephony"\n\n'
        "    invoke-static {v0}, Landroid/os/ServiceManager;->checkService(Ljava/lang/String;)Landroid/os/IBinder;\n\n"
        "    move-result-object v0\n\n"
        "    if-nez v0, :cond_0\n\n"
        "    :cond_2"
    )
    pdn.write_text(code[:cell.start()] + cell[0].replace(condition, branch) + code[cell.end():])

    wrapper = tree / "com/sec/internal/helper/os/ServiceStateWrapper.smali"
    code = wrapper.read_text()
    snapshot = "    invoke-virtual {p0}, Landroid/telephony/ServiceState;->getSnapshotStatus()I"
    if code.count(snapshot) != 1:
        raise ValueError("Unexpected Samsung snapshot API")
    wrapper.write_text(code.replace(snapshot, f"    invoke-static {{p0}}, {COMPAT}->snapshotStatus(Landroid/telephony/ServiceState;)I"))

    owner = "Lcom/sec/internal/ims/core/RegistrationRatDecider;"
    path = tree / (owner[1:-1] + ".smali")
    code = path.read_text()
    match, = re.finditer(r"(?ms)^\.method public getAvailableMobileNetwork\(\)I\n.*?^\.end method$", code)
    marker = "    :cond_1\n    sget-object v1, "
    if match[0].count(marker) != 1:
        raise ValueError("Unexpected mobile RAT selector")
    inserted = (
        "    :cond_1\n"
        f"    iget-object v1, p0, {owner}->context:Landroid/content/Context;\n\n"
        f"    iget v2, p0, {owner}->phoneId:I\n\n"
        f"    invoke-static {{v1, v2, v0}}, {COMPAT}->resolveMobileRat(Landroid/content/Context;II)I\n\n"
        "    move-result v0\n\n"
        "    sget-object v1, "
    )
    path.write_text(code[:match.start()] + match[0].replace(marker, inserted) + code[match.end():])

    compat = tree / (COMPAT[1:-1] + ".smali")
    work = scratch / "compat"
    work.mkdir()
    methods = (HERE / "ims-mobile-rat-method.smali").read_text()
    if diagnose:
        methods += "\n" + (HERE / "ims-agent-diagnostic.smali").read_text()
    (work / compat.name).write_text(compat.read_text().rstrip() + "\n\n" + methods)
    seed = Path(listener[1:-1] + ".smali")
    (work / seed.name).write_bytes((HERE / seed.name).read_bytes())
    (work / pdn.name).write_bytes(pdn.read_bytes())
    (work / settings.name).write_bytes(settings.read_bytes())
    (work / handler_path.name).write_bytes(handler_path.read_bytes())
    smali = EPDG["APKS"]["smali"]
    dex = scratch / "compat.dex"
    smali("smali", "assemble", "--api", "29", work, "-o", dex)
    normal = scratch / "canonical"
    smali("baksmali", "disassemble", "--sequential-labels", dex, "-o", normal)
    compat.write_bytes((normal / (COMPAT[1:-1] + ".smali")).read_bytes())
    pdn.write_bytes((normal / pdn.relative_to(tree)).read_bytes())
    settings.write_bytes((normal / settings.relative_to(tree)).read_bytes())
    handler_path.write_bytes((normal / handler_path.relative_to(tree)).read_bytes())
    with (tree / seed).open("xb") as out:
        out.write((normal / seed).read_bytes())


if __name__ == "__main__":
    source, destination = map(Path, sys.argv[1:3])
    diagnostic = sys.argv[3:] == ["--diagnostic"]
    with tempfile.TemporaryDirectory(prefix="p3s-ims-rat-") as folder:
        scratch = Path(folder)
        apk = EPDG["APKS"]["patch_apk"](
            "imsservice", source, BASE, scratch,
            lambda blob, stage: EPDG["rewrite_dex"](blob, stage, lambda tree: edit(tree, scratch, diagnostic)),
            permission="android.permission.READ_PRECISE_PHONE_STATE",
        )
        with destination.open("xb") as output:
            output.write(apk)
