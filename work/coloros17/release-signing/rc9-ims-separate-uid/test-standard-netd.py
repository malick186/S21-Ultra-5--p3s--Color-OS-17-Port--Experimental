"""Host regression checks for the standard-netd ePDG operations."""

from pathlib import Path
import subprocess
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parent / "routing/com/p3s/epdg"
STUBS = {
    "android/os/RemoteException.java": """package android.os;
public class RemoteException extends Exception {
    public RemoteException(String message) { super(message); }
}""",
    "android/os/IBinder.java": """package android.os;
public interface IBinder { String getInterfaceDescriptor() throws RemoteException; }""",
    "android/net/Network.java": """package android.net;
public class Network { public int getNetId() { return 107; } }""",
    "android/net/NetworkCapabilities.java": """package android.net;
public class NetworkCapabilities {
    public static final int TRANSPORT_CELLULAR = 0, TRANSPORT_WIFI = 1, NET_CAPABILITY_NOT_VPN = 15;
    public boolean wifi = true, noVpn = true;
    public boolean hasTransport(int type) { return wifi && type == TRANSPORT_WIFI; }
    public boolean hasCapability(int type) { return noVpn && type == NET_CAPABILITY_NOT_VPN; }
}""",
    "android/net/LinkProperties.java": """package android.net;
import java.util.*;
public class LinkProperties {
    public String iface = "wlan0";
    public final List<RouteInfo> routes = new ArrayList<>();
    public final List<LinkAddress> addresses = new ArrayList<>();
    public String getInterfaceName() { return iface; }
    public List<RouteInfo> getRoutes() { return routes; }
    public List<LinkAddress> getLinkAddresses() { return addresses; }
}""",
    "android/net/LinkAddress.java": """package android.net;
import java.net.InetAddress;
public class LinkAddress {
    private final InetAddress address;
    public LinkAddress(InetAddress address) { this.address = address; }
    public InetAddress getAddress() { return address; }
}""",
    "android/net/ConnectivityManager.java": """package android.net;
public class ConnectivityManager {
    public final NetworkCapabilities caps = new NetworkCapabilities();
    public final LinkProperties links = new LinkProperties();
    public NetworkCapabilities getNetworkCapabilities(Network n) { return caps; }
    public LinkProperties getLinkProperties(Network n) { return links; }
}""",
    "android/net/RouteInfoParcel.java": """package android.net;
public class RouteInfoParcel {
    public String ifName, destination, nextHop;
    public int mtu;
}""",
    "android/net/RouteInfo.java": """package android.net;
import java.net.*;
public class RouteInfo {
    private final String iface;
    private final InetAddress gateway;
    private final int type;
    public RouteInfo(String iface, String gateway, int type) throws Exception {
        this.iface = iface;
        this.gateway = InetAddress.getByName(gateway);
        this.type = type;
    }
    public String getInterface() { return iface; }
    public String getDestination() { return "::/0"; }
    public InetAddress getGateway() { return gateway; }
    public int getMtu() { return 1300; }
    public int getType() { return type; }
}""",
    "android/net/INetd.java": """package android.net;
import android.os.*;
public interface INetd extends IBinder {
    int getInterfaceVersion();
    String getProcSysNet(int f, int c, String i, String k) throws RemoteException;
    void setProcSysNet(int f, int c, String i, String k, String v) throws RemoteException;
    void networkUpdateRouteParcel(int n, RouteInfoParcel p) throws RemoteException;
    class Stub { public static INetd asInterface(IBinder binder) { return (INetd) binder; } }
}""",
    "com/p3s/epdg/TestNetd.java": """package com.p3s.epdg;
import android.net.*;
import android.os.RemoteException;
final class TestNetd {
    interface Action { void run() throws Exception; }
    static void check(boolean value) { if (!value) throw new AssertionError(); }
    static void reject(Action action) throws Exception {
        try { action.run(); } catch (RemoteException expected) { return; }
        throw new AssertionError("Expected RemoteException");
    }
    static final class FakeNetd implements INetd {
        int version = 18, routeUpdates;
        boolean failWrite;
        String autoConf = "0";
        public String getInterfaceDescriptor() { return "android.net.INetd"; }
        public int getInterfaceVersion() { return version; }
        private void verifySysctl(int f, int c, String i, String k) {
            check(f == 6 && c == 1 && i.equals("ipsec0") && k.equals("autoconf"));
        }
        public String getProcSysNet(int f, int c, String i, String k) {
            verifySysctl(f, c, i, k);
            return autoConf;
        }
        public void setProcSysNet(int f, int c, String i, String k, String v)
                throws RemoteException {
            verifySysctl(f, c, i, k);
            autoConf = v;
            if (failWrite && v.equals("1")) throw new RemoteException("write failed after effect");
        }
        public void networkUpdateRouteParcel(int n, RouteInfoParcel p) {
            check(n == 107 && p.ifName.equals("wlan0") && p.destination.equals("::/0")
                    && p.nextHop.startsWith("fe80:") && p.mtu == 1300);
            routeUpdates++;
        }
    }
    public static void main(String[] args) throws Exception {
        FakeNetd server = new FakeNetd();
        server.version = 17;
        reject(() -> new Rc9Netd(server));
        server.version = 18;
        Rc9Netd adapter = new Rc9Netd(server);
        int[] releases = {0};
        Ipv6Dad ipv6 = new Ipv6Dad(adapter, (uid, iface) -> {
            check(uid == 10501 && iface.equals("ipsec0"));
            return () -> releases[0]++;
        });
        server.failWrite = true;
        reject(() -> ipv6.setAutoConf(10501, "ipsec0", true));
        check(server.autoConf.equals("0"));
        server.failWrite = false;
        ipv6.setAutoConf(10501, "ipsec0", true);
        check(server.autoConf.equals("1") && releases[0] == 2);
        ConnectivityManager connectivity = new ConnectivityManager();
        Network wifi = new Network();
        EpdgGateway gateway = new EpdgGateway(connectivity, (uid, network) -> {
            if (uid != 10501 || network != wifi) throw new RemoteException("underlay ownership");
            return new EpdgGateway.UpstreamLease() {
                public String interfaceName() { return "wlan0"; }
                public void close() { releases[0]++; }
            };
        }, adapter);
        connectivity.links.routes.add(new RouteInfo("wlan0", "fe80::1", 1));
        connectivity.links.routes.add(new RouteInfo("wlan0", "2001:db8::1", 1));
        connectivity.links.routes.add(new RouteInfo("wlan0", "192.0.2.1", 1));
        connectivity.links.routes.add(new RouteInfo("rmnet4", "fe80::2", 1));
        connectivity.links.routes.add(new RouteInfo("wlan0", "fe80::3", 7));
        gateway.refresh(10501, wifi);
        check(server.routeUpdates == 1);
        reject(() -> gateway.refresh(10501, new Network()));
        connectivity.caps.wifi = false;
        reject(() -> gateway.refresh(10501, wifi));
        connectivity.caps.wifi = true;
        connectivity.caps.noVpn = false;
        reject(() -> gateway.refresh(10501, wifi));
        connectivity.caps.noVpn = true;
        connectivity.links.iface = "rmnet4";
        reject(() -> gateway.refresh(10501, wifi));
        check(server.routeUpdates == 1 && releases[0] == 6);
        System.out.println("Passed netd V18 validation, autoconf rollback, route encoding, and Wi-Fi underlay controls.");
    }
}""",
}

if __name__ == "__main__":
    with TemporaryDirectory() as directory:
        root = Path(directory)
        for name, content in STUBS.items():
            path = root / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_text(content, encoding="utf-8")
        classes = root / "classes"
        subprocess.run(
            ["javac", "--release", "8", "-d", classes, *root.rglob("*.java"),
             *(SOURCE / name for name in ("Ipv6Dad.java", "EpdgGateway.java", "Rc9Netd.java"))],
            check=True,
        )
        subprocess.run(["java", "-cp", classes, "com.p3s.epdg.TestNetd"], check=True)
