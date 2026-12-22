package com.gnm.fingerprint.probes;

import jakarta.enterprise.context.ApplicationScoped;
import java.net.InetSocketAddress;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.List;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.SSLSocketFactory;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * SSL/TLS X.509 Certificate Common Name (CN) Probe.
 *
 * <p>Establishes a raw SSL/TLS socket connection to known HTTPS service ports (e.g. 443, 8443, 8006
 * Proxmox VE). Configures a trust-all X509TrustManager to inspect self-signed certificates.
 * Extracts the Subject X.500 Distinguished Name (DN) Common Name (CN=) to determine device/service
 * hostname. Priority 80.
 */
@ApplicationScoped
@SuppressWarnings(
        "java:S4830") // Permissive SSL required for probing self-signed certificates on local
// network hardware
public class TlsCertProbe implements NetworkProbe {

    private static final java.util.Set<Integer> KNOWN_PLAINTEXT_PORTS =
            java.util.Set.of(
                    21, 22, 23, 25, 53, 80, 110, 111, 135, 139, 143, 445, 554, 1883, 3306, 5900,
                    6053, 8000, 8080, 8123, 8291, 9100);

    private static final SSLSocketFactory TRUST_ALL_FACTORY = buildTrustAllFactory();

    private static SSLSocketFactory buildTrustAllFactory() {
        try {
            TrustManager[] trustAllCerts =
                    new TrustManager[] {
                        new X509TrustManager() {
                            @Override
                            public X509Certificate[] getAcceptedIssuers() {
                                return new X509Certificate[0];
                            }

                            @Override
                            public void checkClientTrusted(
                                    X509Certificate[] certs, String authType) {}

                            @Override
                            public void checkServerTrusted(
                                    X509Certificate[] certs, String authType) {}
                        }
                    };
            SSLContext sc = SSLContext.getInstance("TLS");
            sc.init(null, trustAllCerts, new SecureRandom());
            return sc.getSocketFactory();
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize permissive TLS factory", e);
        }
    }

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
        for (int port : portsToTry) {
            try (SSLSocket socket = (SSLSocket) TRUST_ALL_FACTORY.createSocket()) {
                socket.connect(new InetSocketAddress(context.getIpAddress(), port), 250);
                socket.setSoTimeout(250);
                socket.startHandshake();

                var certs = socket.getSession().getPeerCertificates();
                if (certs != null && certs.length > 0 && certs[0] instanceof X509Certificate cert) {
                    String dn = cert.getSubjectX500Principal().getName();
                    for (String part : dn.split(",")) {
                        part = part.trim();
                        if (part.startsWith("CN=")) {
                            String cn = part.substring(3);
                            if (!cn.isEmpty()
                                    && !cn.contains(" ")
                                    && !cn.equalsIgnoreCase("localhost")) {
                                context.setResolvedHostname(cn);
                                return;
                            }
                        }
                    }
                }
            } catch (Exception ignored) {
                // Non-TLS or unreachable port; try next candidate
            }
        }
    }
}
