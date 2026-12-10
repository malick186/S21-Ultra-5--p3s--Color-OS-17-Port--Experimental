"""Exercise the ePDG traffic-control code inside a fresh Linux network namespace."""

from pathlib import Path
import socket
import subprocess
from tempfile import TemporaryDirectory

SOURCE = Path(__file__).resolve().parent / "routing/com/p3s/epdg/TcRedirects.java"
HARNESS = """import com.p3s.epdg.TcRedirects;
import java.io.IOException;
import java.util.concurrent.atomic.AtomicBoolean;

public class TestTc {
    private static final String COOKIE = "b512da2eec684fe6975c7cbc16890d01";

    private static void require(boolean condition) {
        if (!condition) throw new AssertionError();
    }

    private static String tc(String... arguments) throws Exception {
        String[] command = new String[arguments.length + 1];
        command[0] = "/usr/sbin/tc";
        System.arraycopy(arguments, 0, command, 1, arguments.length);
        Process process = new ProcessBuilder(command).redirectErrorStream(true).start();
        byte[] output = process.getInputStream().readAllBytes();
        require(process.waitFor() == 0);
        return new String(output);
    }

    private static TcRedirects adapter(String owner, AtomicBoolean valid) {
        return new TcRedirects("/usr/sbin/tc", System.getProperty("p3s.reader"), (uid, mobile, iwlan) -> {
            if (uid != 10501 || !mobile.equals("imsm") || !iwlan.equals("imsi")) {
                throw new IOException("foreign pair");
            }
            return new TcRedirects.Lease() {
                public void verify() throws IOException {
                    if (!valid.get()) throw new IOException("stale pair");
                }
                public String filterCookie() { return owner; }
                public void close() {}
            };
        });
    }

    private static void verifyRejected(TcRedirects rules) throws Exception {
        try {
            rules.disable(10501, "imsm", "imsi");
        } catch (IOException expected) {
            return;
        }
        throw new AssertionError("Request removed a foreign or stale filter");
    }

    public static void main(String[] args) throws Exception {
        AtomicBoolean valid = new AtomicBoolean(true);
        TcRedirects rules = adapter(COOKIE, valid);
        rules.enable(10501, "imsm", "imsi");
        rules.enable(10501, "imsm", "imsi");
        require(tc("filter", "show", "dev", "imsm", "egress", "pref", "49140")
                .contains("Egress Redirect to device imsi"));
        require(tc("filter", "show", "dev", "imsi", "ingress", "pref", "49140")
                .contains("Ingress Redirect to device imsm"));
        verifyRejected(adapter("ac69062b574e4467b9ea45f370bcfc79", valid));
        valid.set(false);
        verifyRejected(rules);
        valid.set(true);
        require(tc("filter", "show", "dev", "imsm", "egress", "pref", "49140").contains(COOKIE));
        rules.disable(10501, "imsm", "imsi");
        rules.disable(10501, "imsm", "imsi");
        require(tc("filter", "show", "dev", "imsm", "egress", "pref", "49140").trim().isEmpty());
        require(tc("filter", "show", "dev", "imsi", "ingress", "pref", "49140").trim().isEmpty());
        require(tc("filter", "show", "dev", "imsm", "egress", "pref", "123").contains("gact"));
        require(tc("qdisc", "show", "dev", "imsm").contains("qdisc clsact"));
        System.out.println("Both directions passed. Cleanup preserved the existing filter and queue.");
    }
}
"""

if [name for _, name in socket.if_nameindex()] != ["lo"]:
    raise SystemExit("Run in a fresh unshare --net namespace")
for name in ("imsm", "imsi"):
    subprocess.run(["ip", "link", "add", name, "type", "veth", "peer", "name", name + "p"], check=True)
subprocess.run(["tc", "qdisc", "add", "dev", "imsm", "clsact"], check=True)
subprocess.run(
    ["tc", "filter", "add", "dev", "imsm", "egress", "protocol", "ip", "pref", "123",
     "matchall", "action", "gact", "pass"],
    check=True,
)
with TemporaryDirectory() as directory:
    test = Path(directory) / "TestTc.java"
    reader = Path(directory) / "read-tc-ownership"
    test.write_text(HARNESS, encoding="utf-8")
    subprocess.run(["cc", "-Wall", "-Wextra", "-Werror", "-o", reader,
                    SOURCE.parents[4] / "read-tc-ownership.c"], check=True)
    subprocess.run(["javac", "-d", directory, SOURCE, SOURCE.with_name("BoundedCommand.java"), test], check=True)
    subprocess.run(["java", f"-Dp3s.reader={reader}", "-cp", directory, "TestTc"], check=True)
    source = str(socket.if_nametoindex("imsm"))
    target = str(socket.if_nametoindex("imsi"))
    cookie = "b512da2eec684fe6975c7cbc16890d01"

    def install_redirect():
        subprocess.run(["tc", "filter", "add", "dev", "imsm", "egress",
                        "protocol", "all", "pref", "49140", "handle", "0x6e9e", "matchall",
                        "action", "mirred", "egress", "redirect", "dev", "imsi", "cookie", cookie],
                       check=True)

    def retire(value):
        return subprocess.run([reader, source, "egress", target, value, "--retire"],
                              capture_output=True, text=True)

    install_redirect()
    foreign = retire("ac69062b574e4467b9ea45f370bcfc79")
    assert (foreign.returncode, foreign.stdout.strip()) == (2, "conflict")
    first = retire(cookie)
    assert (first.returncode, first.stdout.strip()) == (0, "removed"), first
    install_redirect()
    subprocess.run(["ip", "link", "del", "imsi"], check=True)
    lost_target = retire(cookie)
    assert lost_target.returncode == 0 and lost_target.stdout.strip() in {"removed", "absent"}, lost_target
    assert retire(cookie).stdout.strip() == "absent"
    foreign = subprocess.check_output(["tc", "filter", "show", "dev", "imsm", "egress", "pref", "123"],
                                      text=True)
    assert "gact" in foreign
    print("Retirement removes owned filters after target loss and preserves foreign filters.")
