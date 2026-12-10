import android.content.Context;
import android.net.IpSecAlgorithm;
import android.net.IpSecManager;
import android.net.IpSecTransform;
import android.os.ParcelFileDescriptor;
import java.io.FileDescriptor;
import java.io.IOException;
import java.net.InetAddress;
import java.util.Objects;

/** Owns both transport transforms for a dedicated SIP socket. */
final class ImsIpSecTransport implements AutoCloseable {
    static final class Association {
        final InetAddress source;
        final InetAddress destination;
        final int spi;
        final IpSecAlgorithm authentication;
        final IpSecAlgorithm encryption;

        Association(InetAddress source, InetAddress destination, int spi,
                    IpSecAlgorithm authentication, IpSecAlgorithm encryption) {
            this.source = Objects.requireNonNull(source);
            this.destination = Objects.requireNonNull(destination);
            this.spi = spi;
            this.authentication = Objects.requireNonNull(authentication);
            this.encryption = encryption;
        }
    }

    private final IpSecManager manager;
    private final ParcelFileDescriptor socket;
    private IpSecTransform inbound;
    private IpSecTransform outbound;
    private boolean attached;
    private boolean closed;

    private ImsIpSecTransport(IpSecManager manager, FileDescriptor socket) throws IOException {
        this.manager = manager;
        this.socket = ParcelFileDescriptor.dup(socket);
    }

    static ImsIpSecTransport attach(Context context, FileDescriptor socket,
                                   Association incoming, Association outgoing)
            throws IOException, IpSecManager.ResourceUnavailableException,
            IpSecManager.SpiUnavailableException {
        if (!incoming.source.equals(outgoing.destination)
                || !incoming.destination.equals(outgoing.source)) {
            throw new IllegalArgumentException("Transport directions must use the same two endpoints");
        }
        IpSecManager manager = Objects.requireNonNull(context.getSystemService(IpSecManager.class),
                "Android IPsec service unavailable");
        ImsIpSecTransport connection = new ImsIpSecTransport(manager, socket);
        try {
            connection.inbound = build(context, manager, incoming);
            connection.outbound = build(context, manager, outgoing);
            manager.applyTransportModeTransform(connection.socket.getFileDescriptor(),
                    IpSecManager.DIRECTION_IN, connection.inbound);
            connection.attached = true;
            manager.applyTransportModeTransform(connection.socket.getFileDescriptor(),
                    IpSecManager.DIRECTION_OUT, connection.outbound);
            return connection;
        } catch (IOException | IpSecManager.ResourceUnavailableException
                 | IpSecManager.SpiUnavailableException | RuntimeException failure) {
            try {
                connection.close();
            } catch (IOException | RuntimeException cleanupFailure) {
                failure.addSuppressed(cleanupFailure);
            }
            throw failure;
        }
    }

    private static IpSecTransform build(Context context, IpSecManager manager, Association association)
            throws IOException, IpSecManager.ResourceUnavailableException,
            IpSecManager.SpiUnavailableException {
        try (IpSecManager.SecurityParameterIndex spi = manager.allocateSecurityParameterIndex(
                association.destination, association.spi)) {
            IpSecTransform.Builder builder = new IpSecTransform.Builder(context)
                    .setAuthentication(association.authentication);
            if (association.encryption != null) {
                builder.setEncryption(association.encryption);
            }
            return builder.buildTransportModeTransform(association.source, spi);
        }
    }

    @Override
    public synchronized void close() throws IOException {
        if (closed) return;
        closed = true;
        try (ParcelFileDescriptor fd = socket;
             IpSecTransform incoming = inbound;
             IpSecTransform outgoing = outbound) {
            if (attached) manager.removeTransportModeTransforms(fd.getFileDescriptor());
        }
    }
}
