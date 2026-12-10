"""Verify session lookup and interface identity in a disconnected namespace."""

from pathlib import Path
import runpy
import socket
import subprocess
from tempfile import TemporaryDirectory

HERE = Path(__file__).resolve().parent
SUPPORT = runpy.run_path(str(HERE / "test-standard-netd.py"))
if [name for _, name in socket.if_nameindex()] != ["lo"]:
    raise SystemExit("Run in a fresh unshare --net namespace")

HARNESS = """package com.p3s.epdg;
import android.net.Network;
import android.net.LinkProperties;
import android.net.NetworkCapabilities;
import java.io.IOException;
import java.net.Inet6Address;
import java.net.InetAddress;
import java.net.NetworkInterface;
import java.util.Collections;
import java.util.concurrent.atomic.AtomicReference;
import org.json.JSONObject;

public final class TestRegistry {
    interface Action { void run() throws Exception; }
    private static void reject(Action action) throws Exception {
        try { action.run(); } catch (IOException expected) { return; }
        throw new AssertionError("Unowned session operation was allowed");
    }
    private static EpdgSessionRegistry.InterfaceIdentity iface(String name) throws Exception {
        return new EpdgSessionRegistry.InterfaceIdentity(name, NetworkInterface.getByName(name).getIndex());
    }
    private static JSONObject properties(int cid) {
        JSONObject payload = new JSONObject().put("cid", cid).put("mIntfName", "imsi")
                .put("mIpv4Addr", "192.0.2.10").put("mIpv6Addr", "%any6");
        return new JSONObject().put("msgType", 5).put("msgData", payload);
    }
    private static JSONObject status(int cid, int state) {
        JSONObject payload = new JSONObject().put("cid", cid).put("stateCode", state)
                .put("errorCode", 0).put("ikeErrorCode", 0);
        return new JSONObject().put("msgType", 4).put("msgData", payload);
    }
    public static void main(String[] args) throws Exception {
        EpdgSessionRegistry registry = new EpdgSessionRegistry();
        Inet6Address source = (Inet6Address) InetAddress.getByName("2001:db8::9");
        Network wifi = new Network();
        EpdgSessionRegistry.Session first = registry.register(
                10501, iface("imsm"), iface("imsi"), iface("imw"), wifi, source);
        try (TcRedirects.Lease pair = registry.acquireImsPair(10501, "imsm", "imsi");
             Ipv6DropRules.Lease drop = registry.acquireDropRule(10501, "imw", source)) {
            if (!pair.filterCookie().equals(drop.ruleCookie())) throw new AssertionError();
            reject(() -> registry.acquireImsPair(10502, "imsm", "imsi"));
            reject(() -> registry.acquireDropRule(10501, "imw", null));
            reject(() -> registry.register(10501, iface("imsm"), iface("imsi"), iface("imw"), wifi, source));
            pair.verify();
            drop.verify();
        }
        try (EpdgGateway.UpstreamLease underlay = registry.acquireWifiUnderlay(10501, wifi)) {
            if (!"imw".equals(underlay.interfaceName())) throw new AssertionError();
        }
        try (TcRedirects.Lease pair = registry.acquireImsPair(10501, "imsm", "imsi")) {
            Process remove = new ProcessBuilder("ip", "link", "del", "imsi").start();
            if (remove.waitFor() != 0) throw new AssertionError();
            Process reuse = new ProcessBuilder("ip", "link", "add", "imsi", "type", "dummy").start();
            if (reuse.waitFor() != 0) throw new AssertionError();
            Process address = new ProcessBuilder("ip", "addr", "add", "192.0.2.42/32", "dev", "imsi").start();
            if (address.waitFor() != 0) throw new AssertionError();
            Process up = new ProcessBuilder("ip", "link", "set", "dev", "imsi", "up").start();
            if (up.waitFor() != 0) throw new AssertionError();
            reject(pair::verify);
        }
        registry.unregisterAfterCleanup(first);
        reject(() -> registry.acquireImsPair(10501, "imsm", "imsi"));

        InetAddress inner = InetAddress.getByName("192.0.2.10");
        ImsTunnelBinding.Context slot2 = new ImsTunnelBinding.Context(12, 3, 1);
        ImsTunnelBinding.Context slot1 = new ImsTunnelBinding.Context(11, 3, 1);
        AtomicReference<ImsTunnelBinding.ModemBearer> modem = new AtomicReference<>();
        ImsTunnelBinding binding = new ImsTunnelBinding(subId -> modem.get(), registry);
        ImsTunnelBinding.ErisTunnel tunnel = new ImsTunnelBinding.ErisTunnel(slot2, iface("imsi"),
                iface("imw"), wifi, Collections.singleton(inner), source);
        reject(() -> binding.bind(10501, tunnel));
        modem.set(new ImsTunnelBinding.ModemBearer(slot1, iface("imsm"), Collections.singleton(inner), true));
        reject(() -> binding.bind(10501, tunnel));
        modem.set(new ImsTunnelBinding.ModemBearer(slot2, iface("imsm"), Collections.singleton(inner), false));
        reject(() -> binding.bind(10501, tunnel));
        modem.set(new ImsTunnelBinding.ModemBearer(slot2, iface("imsm"),
                Collections.singleton(InetAddress.getByName("192.0.2.50")), true));
        reject(() -> binding.bind(10501, tunnel));
        modem.set(new ImsTunnelBinding.ModemBearer(slot2, iface("imsm"), Collections.singleton(inner), true));
        EpdgSessionRegistry.Session joined = binding.bind(10501, tunnel);
        try (TcRedirects.Lease pair = registry.acquireImsPair(10501, "imsm", "imsi")) {
            pair.verify();
            ImsTunnelBinding.Context redial = new ImsTunnelBinding.Context(12, 3, 2);
            modem.set(new ImsTunnelBinding.ModemBearer(redial, iface("imsm"),
                    Collections.singleton(inner), true));
            reject(pair::verify);
        }
        registry.unregisterAfterCleanup(joined);
        reject(() -> binding.bind(10501, tunnel));

        ImsTunnelBinding.Context active = new ImsTunnelBinding.Context(12, 3, 3);
        modem.set(new ImsTunnelBinding.ModemBearer(active, iface("imsm"), Collections.singleton(inner), true));
        ErisHandover handover = new ErisHandover(subId -> modem.get(), binding);
        String socket = "1010101010101010";
        ErisHandover.Request pending = handover.begin(12, 3, socket, 7, "imsi", wifi);
        LinkProperties links = new LinkProperties();
        links.iface = "imw";
        NetworkCapabilities caps = new NetworkCapabilities();
        reject(() -> handover.connected(10501, pending, "2020202020202020", 7, "imsi",
                Collections.singleton(inner), wifi, caps, links, null));
        reject(() -> handover.connected(10501, pending, socket, 3, "imsi",
                Collections.singleton(inner), wifi, caps, links, null));
        reject(() -> handover.connected(10501, pending, socket, 7, "imsi",
                Collections.singleton(inner), wifi, caps, links, source));
        reject(() -> handover.connected(10501, pending, socket, 7, "imsi",
                Collections.singleton(inner), wifi, caps, links, null));
        Process sameInner = new ProcessBuilder("ip", "addr", "add", "192.0.2.10/32", "dev", "imsi").start();
        if (sameInner.waitFor() != 0) throw new AssertionError();
        EpdgSessionRegistry.Session bound = handover.connected(10501, pending, socket, 7, "imsi",
                Collections.singleton(inner), wifi, caps, links, null);
        reject(() -> handover.connected(10501, pending, socket, 7, "imsi",
                Collections.singleton(inner), wifi, caps, links, null));
        java.util.concurrent.atomic.AtomicBoolean broken = new java.util.concurrent.atomic.AtomicBoolean(true);
        java.util.concurrent.atomic.AtomicInteger filterAttempts = new java.util.concurrent.atomic.AtomicInteger();
        EpdgRetirement retirement = new EpdgRetirement(registry, (op, from, kind, to, cookie) -> {
            if (op == BoundedCommand.Operation.RETIRE_FILTER) {
                filterAttempts.incrementAndGet();
                if (broken.get() && "egress".equals(kind)) throw new IOException("Injected cleanup failure");
                return new BoundedCommand.Result(0, "absent");
            }
            if (op == BoundedCommand.Operation.CHECK_DROP) {
                return new BoundedCommand.Result(1, "Bad rule (does a matching rule exist");
            }
            throw new AssertionError("Retirement attempted an unexpected operation");
        });
        reject(() -> retirement.retire(bound));
        if (filterAttempts.get() != 2) throw new AssertionError("Cleanup stopped after the first failure");
        reject(() -> registry.acquireImsPair(10501, "imsm", "imsi"));
        reject(() -> registry.register(10501, iface("imsm"), iface("imsi"), iface("imw"), wifi, null));
        broken.set(false);
        retirement.retire(bound);
        retirement.retire(bound);
        if (filterAttempts.get() != 4) throw new AssertionError("Cleanup retry was not idempotent");
        ErisEventJoin messages = new ErisEventJoin(7);
        if (messages.accept(status(3, 1)) != null || messages.accept(properties(7)) != null) {
            throw new AssertionError("A report was emitted without a matching connection event");
        }
        ErisEventJoin.Report report = messages.accept(status(7, 1));
        if (report == null || report.cid != 7 || !"imsi".equals(report.iface)
                || !Collections.singleton(inner).equals(report.addresses)
                || messages.accept(properties(7)) != null) throw new AssertionError();
        ErisEventJoin retired = new ErisEventJoin(7);
        if (retired.accept(status(7, 1)) != null || retired.accept(status(7, 2)) != null
                || retired.accept(properties(7)) != null) throw new AssertionError();
        ErisEventJoin statusFirst = new ErisEventJoin(7);
        if (statusFirst.accept(status(7, 1)) != null || statusFirst.accept(properties(7)) == null) {
            throw new AssertionError("Status-first report was lost");
        }
        System.out.println("Session ownership, IPv6 scope and interface reuse checks passed.");
        System.out.println("IMS handover binding rejects cross-SIM CIDs, ordinary data, and stale activations.");
        System.out.println("Eris admission rejects foreign sockets, wrong CIDs, uninstalled addresses, and replay.");
        System.out.println("Eris reports require connected status and properties for the same live request.");
        System.out.println("Retirement revokes access before cleanup and retries a partial failure.");
    }
}
"""

for offset, name in enumerate(("imsm", "imsi", "imw"), start=10):
    subprocess.run(["ip", "link", "add", name, "type", "dummy"], check=True)
    subprocess.run(["ip", "address", "add", f"192.0.2.{offset}/32", "dev", name], check=True)
    subprocess.run(["ip", "link", "set", "dev", name, "up"], check=True)
with TemporaryDirectory() as directory:
    root = Path(directory)
    stubs = {name: text for name, text in SUPPORT["STUBS"].items() if name.startswith("android/")}
    stubs["android/net/InetAddresses.java"] = """package android.net;
import java.net.*;
public final class InetAddresses {
    public static InetAddress parseNumericAddress(String address) {
        if (!address.matches("[0-9a-fA-F:.]+")) throw new IllegalArgumentException();
        try { return InetAddress.getByName(address); }
        catch (UnknownHostException e) { throw new IllegalArgumentException(e); }
    }
}
"""
    stubs["org/json/JSONException.java"] = """package org.json;
public final class JSONException extends RuntimeException {
    public JSONException(String message) { super(message); }
}
"""
    stubs["org/json/JSONObject.java"] = """package org.json;
import java.util.HashMap;
public final class JSONObject {
    private final HashMap<String,Object> values = new HashMap<>();
    public JSONObject put(String key, Object value) { values.put(key, value); return this; }
    public JSONObject getJSONObject(String key) { return (JSONObject) values.get(key); }
    public int getInt(String key) { return (Integer) values.get(key); }
    public String getString(String key) { return (String) values.get(key); }
    public String optString(String key, String fallback) {
        Object value = values.get(key);
        return value == null ? fallback : (String) value;
    }
}
"""
    stubs["com/p3s/epdg/TestRegistry.java"] = HARNESS
    for name, content in stubs.items():
        file = root / name
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(content, encoding="utf-8")
    sources = (
        "BoundedCommand.java", "TcRedirects.java", "Ipv6DropRules.java", "Ipv6Dad.java",
        "EpdgGateway.java", "EpdgSessionRegistry.java", "ImsTunnelBinding.java",
        "ErisHandover.java", "ErisEventJoin.java",
        "Ip6tablesFirewall.java", "EpdgRetirement.java",
    )
    subprocess.run(["javac", "--release", "8", "-d", root, *root.rglob("*.java"),
                    *(SUPPORT["SOURCE"] / name for name in sources)], check=True)
    subprocess.run(["java", "-cp", root, "com.p3s.epdg.TestRegistry"], check=True)
