package com.gnm.containers.tls;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsServer;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyStore;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.concurrent.Executors;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class TlsTrustServiceTest {

    @TempDir static Path tempDir;

    private static HttpsServer httpsServer;
    private static int serverPort;
    private static final TlsTrustService service = new TlsTrustService();

    @BeforeAll
    static void startSelfSignedHttpsServer() throws Exception {
        Path keystorePath = tempDir.resolve("selfsigned.p12");
        char[] password = "changeit".toCharArray();

        Process process =
                new ProcessBuilder(
                                List.of(
                                        "keytool",
                                        "-genkeypair",
                                        "-alias",
                                        "test",
                                        "-keyalg",
                                        "RSA",
                                        "-keysize",
                                        "2048",
                                        "-storetype",
                                        "PKCS12",
                                        "-keystore",
                                        keystorePath.toString(),
                                        "-storepass",
                                        new String(password),
                                        "-dname",
                                        "CN=localhost, O=GNM-Test",
                                        "-ext",
                                        "SAN=DNS:localhost,IP:127.0.0.1",
                                        "-validity",
                                        "7"))
                        .redirectErrorStream(true)
                        .start();
        int exit = process.waitFor();
        assertEquals(0, exit, "keytool failed to generate test self-signed cert");

        KeyStore ks = KeyStore.getInstance("PKCS12");
        try (InputStream is = Files.newInputStream(keystorePath)) {
            ks.load(is, password);
        }
        KeyManagerFactory kmf =
                KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(ks, password);

        SSLContext serverCtx = SSLContext.getInstance("TLS");
        serverCtx.init(kmf.getKeyManagers(), null, null);

        httpsServer = HttpsServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        httpsServer.setHttpsConfigurator(new HttpsConfigurator(serverCtx));
        httpsServer.createContext(
                "/ping",
                exchange -> {
                    byte[] body = "pong".getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                });
        httpsServer.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        httpsServer.start();
        serverPort = httpsServer.getAddress().getPort();
    }

    @AfterAll
    static void stopServer() {
        if (httpsServer != null) {
            httpsServer.stop(0);
        }
    }

    @Test
    void selfSignedCertIsBlockedByDefaultAndAllowedOnlyWhenExactFingerprintPinned()
            throws Exception {
        // 1. Fail-closed when no fingerprint is pinned
        SSLContext unpinnedCtx = service.buildSslContextWithPins("127.0.0.1", serverPort, Set.of());
        HttpClient unpinnedClient = HttpClient.newBuilder().sslContext(unpinnedCtx).build();
        HttpRequest req =
                HttpRequest.newBuilder()
                        .uri(URI.create("https://127.0.0.1:" + serverPort + "/ping"))
                        .GET()
                        .build();

        Exception blockedEx =
                assertThrows(
                        Exception.class,
                        () -> unpinnedClient.send(req, HttpResponse.BodyHandlers.ofString()));
        Optional<UntrustedTlsCertificateException> cause =
                TlsTrustService.findUntrustedCertCause(blockedEx);
        assertTrue(cause.isPresent(), "Expected UntrustedTlsCertificateException in cause chain");
        assertNotNull(cause.get().getPeerCertificate());
        assertFalse(cause.get().getPeerCertificate().trustedBySystemCa());
        assertFalse(cause.get().getPeerCertificate().trustedByPin());

        // 2. Credential-free inspection returns same fingerprint and PEM
        TlsTrustService.PeerCertificateInfo inspected =
                service.inspectPeerCertificate("127.0.0.1", serverPort);
        assertEquals(
                cause.get().getPeerCertificate().sha256Fingerprint(),
                inspected.sha256Fingerprint());
        assertTrue(inspected.pemCertificate().contains("BEGIN CERTIFICATE"));
        assertTrue(inspected.subjectDn().contains("CN=localhost"));
        assertFalse(inspected.trustedBySystemCa());

        // 3. Pinning wrong fingerprint still blocks
        SSLContext wrongPinCtx =
                service.buildSslContextWithPins(
                        "127.0.0.1", serverPort, Set.of("00:11:22:33:44:55"));
        HttpClient wrongPinClient = HttpClient.newBuilder().sslContext(wrongPinCtx).build();
        assertThrows(
                Exception.class,
                () -> wrongPinClient.send(req, HttpResponse.BodyHandlers.ofString()));

        // 4. Pinning exact fingerprint allows connection
        SSLContext pinnedCtx =
                service.buildSslContextWithPins(
                        "127.0.0.1", serverPort, Set.of(inspected.sha256Fingerprint()));
        HttpClient pinnedClient = HttpClient.newBuilder().sslContext(pinnedCtx).build();
        HttpResponse<String> okResp = pinnedClient.send(req, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, okResp.statusCode());
        assertEquals("pong", okResp.body());
    }

    @Test
    void parseHostPortHandlesHttpsUrlsAndBareHosts() {
        TlsTrustService.HostPort p1 =
                TlsTrustService.parseHostPort("https://portainer.local:9443/api", null);
        assertEquals("portainer.local", p1.host());
        assertEquals(9443, p1.port());

        TlsTrustService.HostPort p2 = TlsTrustService.parseHostPort("https://registry.io", null);
        assertEquals("registry.io", p2.host());
        assertEquals(443, p2.port());

        TlsTrustService.HostPort p3 = TlsTrustService.parseHostPort("my.host", 8443);
        assertEquals("my.host", p3.host());
        assertEquals(8443, p3.port());

        TlsTrustService.HostPort p4 = TlsTrustService.parseHostPort("http://portainer.local", null);
        assertEquals("portainer.local", p4.host());
        assertEquals(80, p4.port());

        TlsTrustService.HostPort p5 = TlsTrustService.parseHostPort("bare.host", null);
        assertEquals(443, p5.port());

        assertThrows(IllegalArgumentException.class, () -> TlsTrustService.parseHostPort("", null));
        assertThrows(
                IllegalArgumentException.class,
                () -> TlsTrustService.parseHostPort("https://", null));
        assertEquals("", TlsTrustService.normalizeFingerprint(null));
        assertEquals("AA:BB", TlsTrustService.normalizeFingerprint(" aa:bb "));
        assertTrue(TlsTrustService.findUntrustedCertCause(new RuntimeException("other")).isEmpty());
        assertNotNull(service.buildSslContextWithPins("localhost", 443, null));
        assertThrows(
                IllegalArgumentException.class,
                () -> service.inspectPeerCertificate("127.0.0.1", 0));
        assertThrows(
                IllegalArgumentException.class,
                () -> service.inspectPeerCertificate("127.0.0.1", 70000));
        assertThrows(
                IllegalStateException.class, () -> service.inspectPeerCertificate("127.0.0.1", 1));

        // Java 21 Portainer empty-Issuer cert parse failure detection & worker DTO mapping
        assertTrue(
                TlsTrustService.isJavaCertParseFailure(
                        new RuntimeException(
                                "(bad_certificate) Failed to parse server certificates")));
        assertTrue(
                TlsTrustService.isJavaCertParseFailure(
                        new RuntimeException(
                                "outer",
                                new RuntimeException(
                                        "Empty issuer DN not allowed in X509Certificates"))));
        assertFalse(
                TlsTrustService.isJavaCertParseFailure(new RuntimeException("connection reset")));
        var mapped =
                service.fromWorkerPeerCert(
                        new com.gnm.pkgmgmt.client.dto.OciWorkerDtos.WorkerPeerCertDto(
                                "192.168.1.177",
                                9443,
                                "aa:bb:cc",
                                "(empty)",
                                "(empty)",
                                "192.168.1.177",
                                null,
                                null,
                                "-----BEGIN CERTIFICATE-----\n...",
                                false));
        assertEquals("AA:BB:CC", mapped.sha256Fingerprint());
        assertFalse(mapped.trustedByPin());
    }
}
