package com.gnm.containers.tls;

import com.gnm.containers.model.TrustedTlsCertificate;
import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.dto.OciWorkerDtos;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.net.InetSocketAddress;
import java.net.Socket;
import java.net.URI;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.cert.CertificateEncodingException;
import java.security.cert.CertificateException;
import java.security.cert.X509Certificate;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.Collection;
import java.util.Collections;
import java.util.List;
import java.util.Locale;
import java.util.Objects;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.stream.Collectors;
import javax.net.ssl.SNIHostName;
import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLEngine;
import javax.net.ssl.SSLParameters;
import javax.net.ssl.SSLSocket;
import javax.net.ssl.TrustManager;
import javax.net.ssl.TrustManagerFactory;
import javax.net.ssl.X509ExtendedTrustManager;
import javax.net.ssl.X509TrustManager;

/**
 * Fail-closed TLS certificate verification and admin-controlled TOFU pinning.
 *
 * <p>Connections to endpoints with self-signed or unknown certificates are rejected before any
 * credentials or HTTP payloads are transmitted. Administrators can inspect the peer certificate via
 * a credential-free handshake and explicitly pin its SHA-256 fingerprint.
 */
@ApplicationScoped
public class TlsTrustService {

    private static final int HANDSHAKE_TIMEOUT_MS = 5_000;

    @Inject Instance<PkgWorkerClient> pkgWorkerClientInstance;

    public record PeerCertificateInfo(
            String host,
            int port,
            String sha256Fingerprint,
            String subjectDn,
            String issuerDn,
            String sans,
            Instant notBefore,
            Instant notAfter,
            String pemCertificate,
            boolean trustedBySystemCa,
            boolean trustedByPin) {}

    public record HostPort(String host, int port) {}

    public static HostPort parseHostPort(String urlOrHost, Integer explicitPort) {
        if (urlOrHost == null || urlOrHost.isBlank()) {
            throw new IllegalArgumentException("Host or URL is required");
        }
        String trimmed = urlOrHost.trim();
        if (trimmed.contains("://")) {
            URI uri = URI.create(trimmed);
            String host = uri.getHost();
            if (host == null || host.isBlank()) {
                throw new IllegalArgumentException("Invalid URL (missing host): " + urlOrHost);
            }
            int port =
                    uri.getPort() > 0
                            ? uri.getPort()
                            : ("http".equalsIgnoreCase(uri.getScheme()) ? 80 : 443);
            return new HostPort(normalizeHost(host), port);
        }
        int port = explicitPort != null && explicitPort > 0 ? explicitPort : 443;
        return new HostPort(normalizeHost(trimmed), port);
    }

    public static String normalizeHost(String host) {
        return host.trim().toLowerCase(Locale.ROOT);
    }

    public static String normalizeFingerprint(String fingerprint) {
        if (fingerprint == null) {
            return "";
        }
        return fingerprint.trim().toUpperCase(Locale.ROOT);
    }

    public static String computeSha256Fingerprint(X509Certificate cert)
            throws CertificateEncodingException {
        try {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            byte[] digest = md.digest(cert.getEncoded());
            StringBuilder sb = new StringBuilder(digest.length * 3);
            for (int i = 0; i < digest.length; i++) {
                if (i > 0) {
                    sb.append(':');
                }
                sb.append(String.format("%02X", digest[i]));
            }
            return sb.toString();
        } catch (CertificateEncodingException e) {
            throw e;
        } catch (Exception e) {
            throw new IllegalStateException("SHA-256 algorithm unavailable", e);
        }
    }

    public static String toPem(X509Certificate cert) throws CertificateEncodingException {
        String encoded =
                Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(cert.getEncoded());
        return "-----BEGIN CERTIFICATE-----\n" + encoded + "\n-----END CERTIFICATE-----\n";
    }

    public static String extractSans(X509Certificate cert) {
        try {
            Collection<List<?>> altNames = cert.getSubjectAlternativeNames();
            if (altNames == null || altNames.isEmpty()) {
                return "";
            }
            List<String> values = new ArrayList<>();
            for (List<?> entry : altNames) {
                if (entry != null && entry.size() >= 2 && entry.get(1) != null) {
                    values.add(String.valueOf(entry.get(1)));
                }
            }
            return String.join(", ", values);
        } catch (Exception e) {
            return "";
        }
    }

    /**
     * Performs a credential-free TLS handshake solely to capture the peer leaf certificate. No HTTP
     * request or credentials are sent.
     */
    public PeerCertificateInfo inspectPeerCertificate(String host, int port) {
        String normalizedHost = normalizeHost(host);
        validatePort(port);

        List<X509Certificate[]> capturedChains = new ArrayList<>();
        X509TrustManager systemTm = loadSystemTrustManager();
        X509TrustManager capturingTm =
                new X509TrustManager() {
                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType)
                            throws CertificateException {
                        systemTm.checkClientTrusted(chain, authType);
                    }

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType)
                            throws CertificateException {
                        if (chain != null && chain.length > 0) {
                            capturedChains.add(chain);
                        }
                        // Always enforce real CA verification so untrusted handshakes abort
                        // immediately after capturing the peer certificate for admin review.
                        systemTm.checkServerTrusted(chain, authType);
                    }

                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return systemTm.getAcceptedIssuers();
                    }
                };

        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {capturingTm}, null);
            try (SSLSocket socket = (SSLSocket) ctx.getSocketFactory().createSocket()) {
                SSLParameters params = socket.getSSLParameters();
                if (!isIpLiteral(normalizedHost)) {
                    params.setServerNames(List.of(new SNIHostName(normalizedHost)));
                }
                socket.setSSLParameters(params);
                socket.connect(new InetSocketAddress(normalizedHost, port), HANDSHAKE_TIMEOUT_MS);
                socket.setSoTimeout(HANDSHAKE_TIMEOUT_MS);
                socket.startHandshake();
            }
        } catch (Exception e) {
            if (capturedChains.isEmpty()) {
                if (isJavaCertParseFailure(e)) {
                    Optional<PeerCertificateInfo> viaWorker =
                            inspectViaPkgWorker(normalizedHost, port);
                    if (viaWorker.isPresent()) {
                        return viaWorker.get();
                    }
                }
                throw new IllegalStateException(
                        "Failed to inspect TLS certificate for "
                                + normalizedHost
                                + ":"
                                + port
                                + ": "
                                + e.getMessage(),
                        e);
            }
        }

        if (capturedChains.isEmpty()) {
            throw new IllegalStateException(
                    "Peer did not present a TLS certificate for " + normalizedHost + ":" + port);
        }

        X509Certificate[] chain = capturedChains.getFirst();
        return buildPeerInfo(
                normalizedHost, port, chain, loadPinnedFingerprints(normalizedHost, port));
    }

    /**
     * Builds a fail-closed {@link SSLContext} that accepts system-trusted CAs OR certificates
     * explicitly pinned by an administrator for {@code (host, port)}.
     */
    public SSLContext buildSslContext(String host, int port) {
        String normalizedHost = normalizeHost(host);
        Set<String> pinnedFingerprints = loadPinnedFingerprints(normalizedHost, port);
        return buildSslContextWithPins(normalizedHost, port, pinnedFingerprints);
    }

    /** Pure helper for deterministic unit tests without database access. */
    public SSLContext buildSslContextWithPins(
            String host, int port, Set<String> pinnedFingerprints) {
        String normalizedHost = normalizeHost(host);
        Set<String> normalizedPins =
                pinnedFingerprints == null
                        ? Collections.emptySet()
                        : pinnedFingerprints.stream()
                                .filter(Objects::nonNull)
                                .map(TlsTrustService::normalizeFingerprint)
                                .collect(Collectors.toSet());

        X509TrustManager systemTm = loadSystemTrustManager();
        X509ExtendedTrustManager pinnedTm =
                new X509ExtendedTrustManager() {
                    @Override
                    public void checkClientTrusted(
                            X509Certificate[] chain, String authType, Socket socket)
                            throws CertificateException {
                        systemTm.checkClientTrusted(chain, authType);
                    }

                    @Override
                    public void checkClientTrusted(
                            X509Certificate[] chain, String authType, SSLEngine engine)
                            throws CertificateException {
                        systemTm.checkClientTrusted(chain, authType);
                    }

                    @Override
                    public void checkClientTrusted(X509Certificate[] chain, String authType)
                            throws CertificateException {
                        systemTm.checkClientTrusted(chain, authType);
                    }

                    @Override
                    public void checkServerTrusted(
                            X509Certificate[] chain, String authType, Socket socket)
                            throws CertificateException {
                        verifyServerChain(chain, authType);
                    }

                    @Override
                    public void checkServerTrusted(
                            X509Certificate[] chain, String authType, SSLEngine engine)
                            throws CertificateException {
                        verifyServerChain(chain, authType);
                    }

                    @Override
                    public void checkServerTrusted(X509Certificate[] chain, String authType)
                            throws CertificateException {
                        verifyServerChain(chain, authType);
                    }

                    private void verifyServerChain(X509Certificate[] chain, String authType)
                            throws CertificateException {
                        if (chain == null || chain.length == 0) {
                            throw new CertificateException("Empty server certificate chain");
                        }
                        try {
                            systemTm.checkServerTrusted(chain, authType);
                            return;
                        } catch (CertificateException systemFailure) {
                            X509Certificate leaf = chain[0];
                            String fp = computeSha256Fingerprint(leaf);
                            if (normalizedPins.contains(fp)) {
                                leaf.checkValidity();
                                return;
                            }
                            PeerCertificateInfo info =
                                    buildPeerInfo(normalizedHost, port, chain, normalizedPins);
                            throw new UntrustedTlsCertificateException(
                                    "Untrusted TLS certificate for "
                                            + normalizedHost
                                            + ":"
                                            + port
                                            + " (SHA-256: "
                                            + fp
                                            + "). An administrator must explicitly trust this"
                                            + " certificate.",
                                    info,
                                    systemFailure);
                        }
                    }

                    @Override
                    public X509Certificate[] getAcceptedIssuers() {
                        return systemTm.getAcceptedIssuers();
                    }
                };

        try {
            SSLContext ctx = SSLContext.getInstance("TLS");
            ctx.init(null, new TrustManager[] {pinnedTm}, null);
            return ctx;
        } catch (Exception e) {
            throw new IllegalStateException("Failed to initialize SSLContext", e);
        }
    }

    @Transactional
    public TrustedTlsCertificate trustCertificate(
            String host, int port, String expectedSha256Fingerprint, String adminUsername) {
        String normalizedHost = normalizeHost(host);
        validatePort(port);
        String expectedFp = normalizeFingerprint(expectedSha256Fingerprint);
        if (expectedFp.isBlank()) {
            throw new IllegalArgumentException("expectedSha256Fingerprint is required");
        }

        PeerCertificateInfo live = inspectPeerCertificate(normalizedHost, port);
        if (!live.sha256Fingerprint().equalsIgnoreCase(expectedFp)) {
            throw new IllegalArgumentException(
                    "Certificate fingerprint mismatch: expected "
                            + expectedFp
                            + " but peer presented "
                            + live.sha256Fingerprint());
        }

        Optional<TrustedTlsCertificate> existing =
                TrustedTlsCertificate.find(
                                "host = ?1 and port = ?2 and sha256Fingerprint = ?3",
                                normalizedHost,
                                port,
                                live.sha256Fingerprint())
                        .firstResultOptional();
        if (existing.isPresent()) {
            return existing.get();
        }

        TrustedTlsCertificate cert = new TrustedTlsCertificate();
        cert.host = normalizedHost;
        cert.port = port;
        cert.sha256Fingerprint = live.sha256Fingerprint();
        cert.pemCertificate = live.pemCertificate();
        cert.subjectDn = live.subjectDn();
        cert.issuerDn = live.issuerDn();
        cert.sans = live.sans();
        cert.notBefore = live.notBefore();
        cert.notAfter = live.notAfter();
        cert.trustedBy =
                adminUsername != null && !adminUsername.isBlank() ? adminUsername : "admin";
        cert.trustedAt = Instant.now();
        cert.persist();
        return cert;
    }

    @Transactional
    public boolean revokeCertificate(UUID id) {
        return TrustedTlsCertificate.deleteById(id);
    }

    public List<TrustedTlsCertificate> listAll() {
        return TrustedTlsCertificate.list("order by trustedAt desc");
    }

    public List<String> getTrustedPemsForHost(String host, int port) {
        String normalizedHost = normalizeHost(host);
        List<TrustedTlsCertificate> certs =
                TrustedTlsCertificate.list("host = ?1 and port = ?2", normalizedHost, port);
        return certs.stream().map(c -> c.pemCertificate).toList();
    }

    public Set<String> getPinnedFingerprints(String host, int port) {
        return loadPinnedFingerprints(normalizeHost(host), port);
    }

    /**
     * Detects JDK 21 strict X.509 parsing rejections (such as Portainer's default Go-generated
     * self-signed certificate with an empty Issuer DN) so callers can fall back to the Go worker's
     * {@code crypto/tls} stack while keeping fail-closed SHA-256 fingerprint pinning.
     */
    public static boolean isJavaCertParseFailure(Throwable t) {
        Throwable cur = t;
        while (cur != null) {
            String msg = cur.getMessage();
            if (msg != null
                    && (msg.contains("Failed to parse server certificates")
                            || msg.contains("Empty issuer DN")
                            || msg.contains("CertificateParsingException"))) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }

    public PeerCertificateInfo fromWorkerPeerCert(OciWorkerDtos.WorkerPeerCertDto w) {
        String normalizedHost = normalizeHost(w.host());
        Set<String> pins = loadPinnedFingerprints(normalizedHost, w.port());
        String fp = normalizeFingerprint(w.sha256Fingerprint());
        return new PeerCertificateInfo(
                normalizedHost,
                w.port(),
                fp,
                w.subjectDn(),
                w.issuerDn(),
                w.sans(),
                w.notBefore(),
                w.notAfter(),
                w.pemCertificate(),
                w.trustedBySystemCa(),
                pins.contains(fp));
    }

    private Optional<PeerCertificateInfo> inspectViaPkgWorker(String normalizedHost, int port) {
        if (pkgWorkerClientInstance == null || !pkgWorkerClientInstance.isResolvable()) {
            return Optional.empty();
        }
        try {
            OciWorkerDtos.WorkerPeerCertDto w =
                    pkgWorkerClientInstance.get().inspectTlsCertificate(normalizedHost, port);
            if (w == null || w.sha256Fingerprint() == null || w.sha256Fingerprint().isBlank()) {
                return Optional.empty();
            }
            return Optional.of(fromWorkerPeerCert(w));
        } catch (Exception ignored) {
            return Optional.empty();
        }
    }

    public static Optional<UntrustedTlsCertificateException> findUntrustedCertCause(Throwable t) {
        Throwable cur = t;
        while (cur != null) {
            if (cur instanceof UntrustedTlsCertificateException utce) {
                return Optional.of(utce);
            }
            cur = cur.getCause();
        }
        return Optional.empty();
    }

    private Set<String> loadPinnedFingerprints(String normalizedHost, int port) {
        try {
            List<TrustedTlsCertificate> certs =
                    TrustedTlsCertificate.list("host = ?1 and port = ?2", normalizedHost, port);
            return certs.stream()
                    .map(c -> normalizeFingerprint(c.sha256Fingerprint))
                    .collect(Collectors.toSet());
        } catch (Exception e) {
            return Collections.emptySet();
        }
    }

    private PeerCertificateInfo buildPeerInfo(
            String normalizedHost,
            int port,
            X509Certificate[] chain,
            Set<String> pinnedFingerprints) {
        try {
            X509Certificate leaf = chain[0];
            String fp = computeSha256Fingerprint(leaf);
            String pem = toPem(leaf);
            boolean trustedBySystem = false;
            try {
                loadSystemTrustManager().checkServerTrusted(chain, "RSA");
                trustedBySystem = true;
            } catch (Exception ignored) {
                // Expected for self-signed or private CA certs
            }
            boolean trustedByPin = pinnedFingerprints != null && pinnedFingerprints.contains(fp);
            return new PeerCertificateInfo(
                    normalizedHost,
                    port,
                    fp,
                    leaf.getSubjectX500Principal().getName(),
                    leaf.getIssuerX500Principal().getName(),
                    extractSans(leaf),
                    leaf.getNotBefore() != null ? leaf.getNotBefore().toInstant() : null,
                    leaf.getNotAfter() != null ? leaf.getNotAfter().toInstant() : null,
                    pem,
                    trustedBySystem,
                    trustedByPin);
        } catch (Exception e) {
            throw new IllegalStateException("Failed to extract peer certificate details", e);
        }
    }

    private X509TrustManager loadSystemTrustManager() {
        try {
            TrustManagerFactory tmf =
                    TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());
            tmf.init((KeyStore) null);
            for (TrustManager tm : tmf.getTrustManagers()) {
                if (tm instanceof X509TrustManager x509) {
                    return x509;
                }
            }
            throw new IllegalStateException("No default X509TrustManager found");
        } catch (Exception e) {
            throw new IllegalStateException("Failed to load default X509TrustManager", e);
        }
    }

    private static void validatePort(int port) {
        if (port < 1 || port > 65535) {
            throw new IllegalArgumentException("Invalid port: " + port);
        }
    }

    private static boolean isIpLiteral(String host) {
        return host.matches("^[0-9.]+$") || host.contains(":");
    }
}
