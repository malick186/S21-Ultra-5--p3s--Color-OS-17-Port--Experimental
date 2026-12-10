import android.content.Context;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.os.Looper;
import android.os.ParcelFileDescriptor;
import android.os.Process;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.SecureRandom;
import java.util.Arrays;

/** Exercise Android transport-mode IPsec locally without sending any traffic. */
public final class ImsTransportIpSecProbe {
    public static void main(String[] args) throws Exception {
        if (Process.myUid() != 2000) {
            throw new IllegalStateException("Run this probe as the unprivileged ADB shell");
        }
        Looper.prepareMainLooper();
        Class<?> activityThread = Class.forName("android.app.ActivityThread");
        Object thread = activityThread.getMethod("systemMain").invoke(null);
        Context system = (Context) activityThread.getMethod("getSystemContext").invoke(thread);
        Context shell = system.createPackageContext("com.android.shell", 0);
        InetAddress loopback = InetAddress.getByName("::1");
        byte[] key = new byte[32];
        SecureRandom random = new SecureRandom();
        random.nextBytes(key);

        try (Socket socket = new Socket()) {
            socket.bind(new InetSocketAddress(loopback, 0));
            IpSecAlgorithm authentication = new IpSecAlgorithm(IpSecAlgorithm.AUTH_HMAC_SHA256, key, 128);
            int spi = 0x10000000 + 2 * random.nextInt(0x08000000);
            ImsIpSecTransport.Association incoming = new ImsIpSecTransport.Association(
                    loopback, loopback, spi, authentication, null);
            ImsIpSecTransport.Association outgoing = new ImsIpSecTransport.Association(
                    loopback, loopback, spi + 1, authentication, null);
            try (ParcelFileDescriptor fd = ParcelFileDescriptor.fromSocket(socket);
                 ImsIpSecTransport transform = ImsIpSecTransport.attach(
                         shell, fd.getFileDescriptor(), incoming, outgoing)) {
                System.out.println("bidirectional_transport_mode_transforms_applied uid=" + Process.myUid());
                verifyFailedAttachment(shell, loopback, spi + 2, authentication, outgoing);
            }
        } finally {
            Arrays.fill(key, (byte) 0);
        }
        System.exit(0);
    }

    private static void verifyFailedAttachment(Context context, InetAddress loopback, int spi,
                                               IpSecAlgorithm authentication,
                                               ImsIpSecTransport.Association existingOutgoing)
            throws Exception {
        ImsIpSecTransport.Association newIncoming = new ImsIpSecTransport.Association(
                loopback, loopback, spi, authentication, null);
        try (Socket socket = new Socket()) {
            socket.bind(new InetSocketAddress(loopback, 0));
            try (ParcelFileDescriptor fd = ParcelFileDescriptor.fromSocket(socket)) {
                try (ImsIpSecTransport ignored = ImsIpSecTransport.attach(
                        context, fd.getFileDescriptor(), newIncoming, existingOutgoing)) {
                    throw new IllegalStateException("An already active SPI should have been rejected");
                } catch (IpSecManager.SpiUnavailableException expected) {
                    System.out.println("conflicting_spi_rejected");
                }
            }
            IpSecManager manager = context.getSystemService(IpSecManager.class);
            try (IpSecManager.SecurityParameterIndex unused = manager.allocateSecurityParameterIndex(loopback, spi)) {
                System.out.println("failed_attachment_released_its_spi");
            }
        }
    }
}
