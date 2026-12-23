package com.gnm.fingerprint.probes;

import jakarta.enterprise.context.ApplicationScoped;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;

/**
 * SSL/TLS X.509 Certificate Common Name (CN) Probe.
 *
 * <p>Establishes a raw SSL/TLS socket connection to known HTTPS service ports (e.g. 443, 8443, 8006
 * Proxmox VE). Validates the chain against the JVM trust store and verifies the target IP before
 * using the certificate common name as a discovery hint. Priority 80.
 */
@ApplicationScoped
public class TlsCertProbe implements NetworkProbe {

    private static final java.util.Set<Integer> KNOWN_PLAINTEXT_PORTS =
            java.util.Set.of(
                    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 445, 554, 1883, 3306, 5900,
                    6053, 8000, 8080, 8123, 8291, 9100);

    @Override
    public int getTimeoutMs() {
        return 750;
    }

    @Override
    public int getPriority() {
        return 80;
    }

    @Override
    public void execute(ProbeContext context) throws Exception {
        List<Integer> portsToTry =
                context.getOpenPorts().isEmpty()
                        ? List.of(8006, 443, 8443)
                        : context.getOpenPorts().stream()
                                .filter(p -> !KNOWN_PLAINTEXT_PORTS.contains(p))
                                .toList();
        var factory = (SSLSocketFactory) SSLSocketFactory.getDefault();
        String ipAddress = context.getIpAddress();
        for (int port : portsToTry) {
            try (Socket tcp = new Socket()) {
                tcp.connect(new InetSocketAddress(ipAddress, port), 250);
                tcp.setSoTimeout(250);
                // Supply the original IP explicitly as the peer identity, not a reverse DNS name.
                try (SSLSocket socket =
                        (SSLSocket) factory.createSocket(tcp, ipAddress, port, true)) {
                    var parameters = socket.getSSLParameters();
                    parameters.setEndpointIdentificationAlgorithm("HTTPS");
                    socket.setSSLParameters(parameters);
                    socket.startHandshake();

                    var certs = socket.getSession().getPeerCertificates();
                    if (certs.length > 0 && certs[0] instanceof X509Certificate cert) {
                        String cn = extractCommonName(cert);
                        if (!cn.isEmpty()
                                && !cn.contains(" ")
                                && !cn.equalsIgnoreCase("localhost")) {
                            context.setResolvedHostname(cn);
                            return;
                        }
                    }
                }
            } catch (Exception ignored) {
                // Non-TLS, unreachable or untrusted endpoint; try next candidate
            }
        }
    }

    private static String extractCommonName(X509Certificate cert) {
        for (String part : cert.getSubjectX500Principal().getName().split(",")) {
            String entry = part.trim();
            if (entry.startsWith("CN=")) return entry.substring(3);
        }
        return "";
    }
}
