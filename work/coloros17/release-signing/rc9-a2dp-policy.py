#!/usr/bin/env python3
"""Validate the RC9 Vendor audio configuration and enable its Bluetooth module."""

import argparse
from hashlib import sha256
from pathlib import Path
import sys
import xml.etree.ElementTree as ET


PRIMARY = "/etc/audio_policy_configuration.xml"
FRAGMENT = "/etc/bluetooth_audio_policy_configuration.xml"
PRIMARY_SHA = "8c6842a95f1c13aaabbecffd4ba374469959f156a18d0c2477d8bc761d2a82c1"
FRAGMENT_SHA = "877d8745fe542a2e1070d773d64c7c6b3d03168679d3d8355dd8ee283c5ec884"
SAMSUNG_BASE_SHA = "cb91646035b17f1a0e671ddf846215979bf0b2ff2e8600b7998acaa327d69819"
A2DP_PORTS = {
    "BT A2DP Out": "AUDIO_DEVICE_OUT_BLUETOOTH_A2DP",
    "BT A2DP Headphones": "AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_HEADPHONES",
    "BT A2DP Speaker": "AUDIO_DEVICE_OUT_BLUETOOTH_A2DP_SPEAKER",
}


def restore_output(primary, fragment):
    if (sha256(primary).hexdigest(), sha256(fragment).hexdigest()) != (PRIMARY_SHA, FRAGMENT_SHA):
        raise ValueError("Expected the exact active audio policy and matching Samsung Bluetooth fragment")
    module = ET.fromstring(fragment)
    if module.attrib != {"name": "bluetooth", "halVersion": "2.0"}:
        raise ValueError("The retained Bluetooth module identity differs")
    for name, device_type in A2DP_PORTS.items():
        port = module.find(f"./devicePorts/devicePort[@tagName='{name}']")
        route = module.find(f"./routes/route[@sink='{name}']")
        if (port is None or port.attrib.get("type") != device_type or port.attrib.get("role") != "sink"
                or route is None or route.attrib.get("sources") != "a2dp output"):
            raise ValueError(f"The retained route for {name} differs")

    # Carry only the Samsung A2DP source route and its three device types.
    mix_ports, device_ports, routes = (module.find(name) for name in ("mixPorts", "devicePorts", "routes"))
    for parent, attribute, retained in ((mix_ports, "name", {"a2dp output"}),
                                        (device_ports, "tagName", A2DP_PORTS), (routes, "sink", A2DP_PORTS)):
        for entry in list(parent):
            if entry.get(attribute) not in retained:
                parent.remove(entry)
    ET.indent(module, space="    ")
    snippet = b"".join(b"        " + line + b"\r\n" for line in ET.tostring(module).splitlines())

    marker = b'        <xi:include href="r_submix_audio_policy_configuration.xml"/>\r\n'
    if primary.count(marker) != 1 or b'<module name="bluetooth"' in primary:
        raise ValueError("The expected module insertion point differs")
    revised = primary.replace(marker, marker + snippet, 1)
    bluetooth = ET.fromstring(revised).findall("./modules/module[@name='bluetooth']")
    if len(bluetooth) != 1 or revised.replace(snippet, b"", 1) != primary or len(revised) > 12288:
        raise ValueError("The audio policy changed outside the added Bluetooth module")
    return revised


def restore_primary_output(primary, stock):
    if (sha256(primary).hexdigest(), sha256(stock).hexdigest()) != (PRIMARY_SHA, SAMSUNG_BASE_SHA):
        raise ValueError("Expected both exact policies before testing the Samsung primary path")
    primary_module = ET.fromstring(primary).find("./modules/module[@name='primary']")
    stock_module = ET.fromstring(stock).find("./modules/module[@name='primary']")
    sources = ("primary-out", "deep-buffer", "fast")
    if {part.get("name") for part in primary_module.findall("./mixPorts/mixPort[@role='source']")} != set(sources):
        raise ValueError("Unexpected set of primary output mixers")
    ports = [part for part in stock_module.findall("./devicePorts/devicePort") if part.get("tagName") in A2DP_PORTS]
    routes = [part for part in stock_module.findall("./routes/route") if part.get("sink") in A2DP_PORTS]
    if {part.get("tagName"): part.get("type") for part in ports} != A2DP_PORTS or len(routes) != len(ports):
        raise ValueError("Samsung's stock A2DP primary routes differ")
    for route in routes:
        route.set("sources", ",".join(sources))
    revised = primary
    for marker, children in ((b"            </devicePorts>\r\n", ports), (b"            </routes>\r\n", routes)):
        addition = bytearray()
        for child in children:
            child.tail = None
            ET.indent(child, space="    ")
            addition.extend(b"".join(b"                " + line + b"\r\n" for line in ET.tostring(child).splitlines()))
        if marker not in revised:
            raise ValueError("Missing primary port or route insertion point")
        revised = revised.replace(marker, bytes(addition) + marker, 1)
    module = ET.fromstring(revised).find("./modules/module[@name='primary']")
    if any(module.find(f"./routes/route[@sink='{name}']").get("sources") != ",".join(sources) for name in A2DP_PORTS):
        raise ValueError("The primary A2DP port set is incomplete")
    return revised


if __name__ == "__main__":
    cli = argparse.ArgumentParser(description=__doc__)
    for argument in ("primary", "fragment"):
        cli.add_argument(argument, type=Path)
    cli.add_argument("--samsung-primary", action="store_true")
    args = cli.parse_args()
    update = restore_primary_output if args.samsung_primary else restore_output
    sys.stdout.buffer.write(update(args.primary.read_bytes(), args.fragment.read_bytes()))
