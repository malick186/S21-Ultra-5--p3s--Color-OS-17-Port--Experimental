"""Stage the exact signed Samsung ePDG client's six missing RC9 operations."""

import argparse
from collections import Counter
from pathlib import Path
import re
import shutil


MANAGEMENT = "Landroid/os/INetworkManagementService;"
CLIENT = "Lcom/p3s/epdg/RoutingClient;"
STRING = "Ljava/lang/String;"
METHODS = {
    "enableEpdg": (STRING * 2 + "Z", 1),
    "disableEpdg": (STRING * 2, 2),
    "setEpdgInterfaceDropRule": (STRING * 2 + "Z", 2),
    "updateDefaultGatewayForEpdg": ("Landroid/net/Network;", 1),
    "disableDAD": (STRING, 1),
    "setAutoConf": (STRING + "Z", 1),
}
CALL = re.compile(
    r"(invoke-interface)(/range)?(\s+\{[^}\n]+\}, )"
    + re.escape(MANAGEMENT) + r"->(\w+)\(([^)]*)\)V"
)


def stage(original, client, target, lifecycle=False):
    observed = Counter()
    changes = {}
    for path in original.rglob("*.smali"):
        content = path.read_text(encoding="utf-8")

        def redirect(match):
            _, form, args, name, parameters = match.groups()
            if name not in METHODS:
                return match[0]
            if parameters != METHODS[name][0]:
                raise ValueError(f"Unexpected ePDG descriptor: {name}({parameters})")
            observed[name] += 1
            return (
                f"invoke-static{form or ''}{args}{CLIENT}->{name}"
                f"(Ljava/lang/Object;{parameters})V"
            )

        rewritten = CALL.sub(redirect, content)
        if rewritten != content:
            changes[path.relative_to(original)] = rewritten
    expected = Counter({name: definition[1] for name, definition in METHODS.items()})
    if observed != expected:
        raise ValueError(f"Unexpected ePDG call sites: {observed}")
    relative_client = Path("com/p3s/epdg/RoutingClient.smali")
    if not (client / relative_client).is_file() or (original / relative_client).exists():
        raise ValueError("Missing compiled helper or helper already embedded in Samsung ePDG")
    declarations = (client / relative_client).read_text(encoding="utf-8")
    for name, (descriptor, _) in METHODS.items():
        if f".method public static {name}(Ljava/lang/Object;{descriptor})V" not in declarations:
            raise ValueError(f"Compiled helper does not export {name}")
    shutil.copytree(original, target)
    for path, content in changes.items():
        (target / path).write_text(content, encoding="utf-8")
    destination = target / relative_client
    destination.parent.mkdir(parents=True)
    shutil.copyfile(client / relative_client, destination)
    if lifecycle:
        patch_lifecycle(target, client)
    print(f"Redirected {sum(observed.values())} ePDG calls in {len(changes)} classes.")


def replace_in_method(contents, signature, old, new):
    marker = signature + "\n"
    if contents.count(marker) != 1:
        raise ValueError(f"Unexpected Eris method {signature}")
    start = contents.index(marker)
    end = contents.index(".end method", start)
    body = contents[start:end]
    if body.count(old) != 1:
        raise ValueError(f"Unexpected Eris call site in {signature}")
    return contents[:start] + body.replace(old, new) + contents[end:]


def patch_lifecycle(target, client):
    directory = target / "com/p3s/epdg"
    helper_sources = []
    for name in ("ErisAppBridge", "ErisEventJoin"):
        files = sorted((client / "com/p3s/epdg").glob(name + "*.smali"))
        if not any(path.name == name + ".smali" for path in files):
            raise ValueError(f"Compiled helper is missing {name}")
        helper_sources.extend(files)
    for path in helper_sources:
        if (directory / path.name).exists():
            raise ValueError(f"Conflicting Eris helper {path.name}")
        shutil.copyfile(path, directory / path.name)

    socket_class = target / "v/a.smali"
    contents = socket_class.read_text(encoding="utf-8")
    enqueue = "    invoke-direct {p0, p1}, Lv/a;->Y(Lv/d;)Lcom/sec/erisclient/ErisError;"
    contents = replace_in_method(contents, ".method public v(Lv/d;)Lcom/sec/erisclient/ErisError;",
                                 enqueue, "    invoke-direct {p0, p1}, Lv/a;->p3sBegin(Lv/d;)V\n\n" + enqueue)
    parsed = ("    invoke-virtual {v3, p1}, Lorg/json/JSONArray;->getJSONObject(I)Lorg/json/JSONObject;\n\n"
              "    move-result-object v0")
    contents = replace_in_method(contents, ".method private G(Ljava/lang/String;)V", parsed,
                                 parsed + "\n\n    invoke-direct {p0, v0}, Lv/a;->p3sEvent(Lorg/json/JSONObject;)V")
    contents += """
.method private p3sBegin(Lv/d;)V
    .locals 7
    iget-object v0, p0, Lv/a;->e:Landroid/content/Context;
    iget-object v1, p0, Lv/a;->c:Landroid/net/LocalSocket;
    invoke-virtual {p1}, Lv/d;->G()I
    move-result v2
    invoke-virtual {p1}, Lv/d;->k()I
    move-result v3
    invoke-virtual {p1}, Lv/d;->C()Ljava/lang/String;
    move-result-object v4
    invoke-virtual {p1}, Lv/d;->L()Ljava/lang/String;
    move-result-object v5
    invoke-virtual {p1}, Lv/d;->B()Ljava/lang/String;
    move-result-object v6
    invoke-static/range {v0 .. v6}, Lcom/p3s/epdg/ErisAppBridge;->begin(Landroid/content/Context;Landroid/net/LocalSocket;IILjava/lang/String;Ljava/lang/String;Ljava/lang/String;)V
    return-void
.end method

.method private p3sEvent(Lorg/json/JSONObject;)V
    .locals 1
    iget-object v0, p0, Lv/a;->c:Landroid/net/LocalSocket;
    invoke-static {v0, p1}, Lcom/p3s/epdg/ErisAppBridge;->event(Landroid/net/LocalSocket;Lorg/json/JSONObject;)V
    return-void
.end method
"""
    socket_class.write_text(contents, encoding="utf-8")

    connector = target / "v/a$d.smali"
    contents = connector.read_text(encoding="utf-8")
    close = "    invoke-virtual {v0}, Landroid/net/LocalSocket;->close()V"
    contents = replace_in_method(contents, ".method public b()V", close,
                                 close + "\n    invoke-static {v0}, Lcom/p3s/epdg/ErisAppBridge;->closed(Landroid/net/LocalSocket;)V")
    connector.write_text(contents, encoding="utf-8")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ("original", "client", "target"):
        parser.add_argument(name, type=Path)
    parser.add_argument("--lifecycle", action="store_true")
    stage(**vars(parser.parse_args()))
