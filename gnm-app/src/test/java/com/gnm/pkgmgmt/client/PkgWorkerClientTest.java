package com.gnm.pkgmgmt.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.times;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.model.Credential;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialCategory;
import com.gnm.model.enums.CredentialType;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.InventorySpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.LockSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PatchExecSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PrivilegeSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.UpdateCheckSpec;
import com.gnm.service.VaultEngine;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class PkgWorkerClientTest {

    private static final String SECRET = "0123456789abcdef0123456789abcdef";
    private static final String TRUSTED_FP = "SHA256:47DEQpj8HBSa+/TImW+5JCeuQeRkm5NMpJWZG3hSuFU";

    private HttpServer mockServer;
    private String baseUrl;

    @BeforeEach
    void setUp() throws Exception {
        mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        mockServer.start();
        baseUrl = "http://127.0.0.1:" + mockServer.getAddress().getPort();
    }

    @AfterEach
    void tearDown() {
        if (mockServer != null) {
            mockServer.stop(0);
        }
    }

    private static PhysicalDevice buildDevice(boolean trustedHostKey) {
        PhysicalDevice d = new PhysicalDevice();
        d.id = UUID.randomUUID();
        d.displayName = "debian-node-1";

        NetworkIdentity id = new NetworkIdentity();
        id.ipAddress = "10.0.0.15";
        id.current = true;
        d.identities = Set.of(id);

        Credential primary = new Credential();
        primary.id = UUID.randomUUID();
        primary.username = "lanalmanac";
        primary.credentialType = CredentialType.SSH_KEY;
        primary.encryptedPayload = new byte[] {10, 20};
        primary.noncePayload = new byte[] {30, 40};
        primary.categories = Set.of(CredentialCategory.PKG_MANAGEMENT);
        d.credentials = List.of(primary);

        NetworkService ssh = new NetworkService();
        ssh.id = UUID.randomUUID();
        ssh.serviceType = "SSH";
        ssh.port = 22;
        ssh.sshHostKey = TRUSTED_FP;
        ssh.sshHostKeyTrusted = trustedHostKey;
        d.services = Set.of(ssh);
        return d;
    }

    @Test
    void refusesToDecryptCredentialWhenSshHostKeyIsUntrusted() {
        VaultEngine vault = mock(VaultEngine.class);
        when(vault.isUnsealed()).thenReturn(true);

        PkgWorkerClient client =
                new PkgWorkerClient(
                        vault,
                        new CredentialResolver(),
                        new ObjectMapper(),
                        baseUrl,
                        SECRET,
                        (device, actualFp) -> {});

        PhysicalDevice untrustedDevice = buildDevice(false);

        PkgWorkerException ex =
                assertThrows(
                        PkgWorkerException.class,
                        () -> client.probeDevice(untrustedDevice, Map.of()));
        assertEquals("SSH_HOST_KEY_NOT_TRUSTED", ex.errorCode());
        verify(vault, never()).decrypt(any(), any());
    }

    @Test
    void signsRequestAndTriggersHostKeyMismatchCallbackWithoutFallback() {
        VaultEngine vault = mock(VaultEngine.class);
        when(vault.isUnsealed()).thenReturn(true);
        when(vault.decrypt(any(), any()))
                .thenAnswer(inv -> "private-key-material".getBytes(StandardCharsets.UTF_8));

        AtomicReference<String> receivedSig = new AtomicReference<>();
        AtomicReference<String> receivedTs = new AtomicReference<>();
        AtomicInteger callCount = new AtomicInteger();

        mockServer.createContext(
                "/v1/probe",
                exchange -> {
                    callCount.incrementAndGet();
                    receivedSig.set(exchange.getRequestHeaders().getFirst("X-GNM-Signature"));
                    receivedTs.set(exchange.getRequestHeaders().getFirst("X-GNM-Timestamp"));
                    byte[] resp =
                            "{\"errorCode\":\"HOST_KEY_MISMATCH\",\"message\":\"key changed\",\"actualFingerprint\":\"SHA256:evilKey\"}"
                                    .getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(502, resp.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(resp);
                    }
                });

        AtomicReference<String> mismatchReported = new AtomicReference<>();
        PhysicalDevice device = buildDevice(true);
        // Add a fallback credential to prove HOST_KEY_MISMATCH never retries with fallback!
        Credential fallback = new Credential();
        fallback.id = UUID.randomUUID();
        fallback.username = "backup";
        fallback.credentialType = CredentialType.PASSWORD;
        fallback.encryptedPayload = new byte[] {1};
        fallback.noncePayload = new byte[] {2};
        fallback.categories = Set.of(CredentialCategory.PKG_MANAGEMENT_FALLBACK);
        device.credentials = List.of(device.credentials.get(0), fallback);

        PkgWorkerClient client =
                new PkgWorkerClient(
                        vault,
                        new CredentialResolver(),
                        new ObjectMapper(),
                        baseUrl,
                        SECRET,
                        (dev, actualFp) -> mismatchReported.set(actualFp));

        PkgWorkerException ex =
                assertThrows(PkgWorkerException.class, () -> client.probeDevice(device, Map.of()));
        assertEquals("HOST_KEY_MISMATCH", ex.errorCode());
        assertEquals("SHA256:evilKey", mismatchReported.get());
        assertNotNull(receivedSig.get());
        assertNotNull(receivedTs.get());
        assertEquals(
                1,
                callCount.get(),
                "HOST_KEY_MISMATCH must never trigger fallback credential retry");
    }

    @Test
    void retriesOnceWithFallbackCredentialOnAuthFailed() {
        VaultEngine vault = mock(VaultEngine.class);
        when(vault.isUnsealed()).thenReturn(true);
        when(vault.decrypt(any(), any()))
                .thenAnswer(inv -> "secret-payload".getBytes(StandardCharsets.UTF_8));

        AtomicInteger callCount = new AtomicInteger();
        mockServer.createContext(
                "/v1/probe",
                exchange -> {
                    int attempt = callCount.incrementAndGet();
                    byte[] resp;
                    int status;
                    if (attempt == 1) {
                        status = 502;
                        resp =
                                "{\"errorCode\":\"AUTH_FAILED\",\"message\":\"primary key rejected\"}"
                                        .getBytes(StandardCharsets.UTF_8);
                    } else {
                        status = 200;
                        resp =
                                "{\"osFacts\":{\"os.id\":\"debian\",\"os.version_major\":\"12\"}}"
                                        .getBytes(StandardCharsets.UTF_8);
                    }
                    exchange.getResponseHeaders().set("Content-Type", "application/json");
                    exchange.sendResponseHeaders(status, resp.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(resp);
                    }
                });

        PhysicalDevice device = buildDevice(true);
        Credential fallback = new Credential();
        fallback.id = UUID.randomUUID();
        fallback.username = "backup-admin";
        fallback.credentialType = CredentialType.PASSWORD;
        fallback.encryptedPayload = new byte[] {5};
        fallback.noncePayload = new byte[] {6};
        fallback.categories = Set.of(CredentialCategory.PKG_MANAGEMENT_FALLBACK);
        device.credentials = List.of(device.credentials.get(0), fallback);

        PkgWorkerClient client =
                new PkgWorkerClient(
                        vault,
                        new CredentialResolver(),
                        new ObjectMapper(),
                        baseUrl,
                        SECRET,
                        (dev, actualFp) -> {});

        var res = client.probeDevice(device, Map.of());
        assertEquals(2, callCount.get());
        assertTrue(res.usedFallback());
        assertEquals(fallback.id, res.credentialId());
        assertEquals("debian", res.response().osFacts().get("os.id"));
        verify(vault, times(2)).decrypt(any(), any());
    }

    @Test
    void rejectsPlainHttpBeforeSendingAnyCredentials() {
        VaultEngine vault = mock(VaultEngine.class);
        when(vault.isUnsealed()).thenReturn(true);

        PkgWorkerClient strictClient =
                new PkgWorkerClient(
                        vault,
                        new CredentialResolver(),
                        new ObjectMapper(),
                        baseUrl, // http://127.0.0.1:...
                        SECRET,
                        (dev, actualFp) -> {},
                        true); // requireTls=true

        PhysicalDevice device = buildDevice(true);
        PkgWorkerException ex =
                assertThrows(
                        PkgWorkerException.class, () -> strictClient.probeDevice(device, Map.of()));
        assertEquals("WORKER_TLS_REQUIRED", ex.errorCode());
        verify(vault, never()).decrypt(any(), any());
    }

    @Test
    void rejectsTlsWorkerWithForgedCertProofBeforeDecryptingCredentials() throws Exception {
        VaultEngine vault = mock(VaultEngine.class);
        when(vault.isUnsealed()).thenReturn(true);

        var certAndServer =
                PkgWorkerTlsTestSupport.startTlsServer(
                        (exchange, certSha256) -> {
                            if ("/v1/health".equals(exchange.getRequestURI().getPath())) {
                                exchange.getResponseHeaders()
                                        .set("X-GNM-Cert-Proof", "forged-proof");
                                exchange.getResponseHeaders()
                                        .set("Content-Type", "application/json");
                                byte[] body =
                                        "{\"status\":\"OK\",\"contractVersion\":\"1.0\",\"workerVersion\":\"test\",\"implementation\":\"go\",\"supportedTransports\":[\"SSH\"]}"
                                                .getBytes(StandardCharsets.UTF_8);
                                exchange.sendResponseHeaders(200, body.length);
                                try (OutputStream os = exchange.getResponseBody()) {
                                    os.write(body);
                                }
                            }
                        });
        try {
            PkgWorkerClient strictClient =
                    new PkgWorkerClient(
                            vault,
                            new CredentialResolver(),
                            new ObjectMapper(),
                            "https://127.0.0.1:" + certAndServer.port(),
                            SECRET,
                            (dev, actualFp) -> {},
                            true);
            PhysicalDevice device = buildDevice(true);
            PkgWorkerException ex =
                    assertThrows(
                            PkgWorkerException.class,
                            () -> strictClient.probeDevice(device, Map.of()));
            assertEquals("WORKER_CERT_PROOF_INVALID", ex.errorCode());
            verify(vault, never()).decrypt(any(), any());
        } finally {
            certAndServer.close();
        }
    }

    @Test
    void acceptsTlsWorkerWithValidCertProofAndSendsNonce() throws Exception {
        VaultEngine vault = mock(VaultEngine.class);
        when(vault.isUnsealed()).thenReturn(true);
        when(vault.decrypt(any(), any()))
                .thenAnswer(inv -> "secret-payload".getBytes(StandardCharsets.UTF_8));

        AtomicReference<String> receivedNonce = new AtomicReference<>();
        var certAndServer =
                PkgWorkerTlsTestSupport.startTlsServer(
                        (exchange, certSha256) -> {
                            String path = exchange.getRequestURI().getPath();
                            if ("/v1/health".equals(path)) {
                                String challenge =
                                        exchange.getRequestHeaders().getFirst("X-GNM-Challenge");
                                String proof =
                                        PkgWorkerHmacSigner.computeCertProof(
                                                SECRET.getBytes(StandardCharsets.UTF_8),
                                                certSha256,
                                                challenge);
                                exchange.getResponseHeaders().set("X-GNM-Cert-Proof", proof);
                                exchange.getResponseHeaders()
                                        .set("Content-Type", "application/json");
                                byte[] body =
                                        "{\"status\":\"OK\",\"contractVersion\":\"1.0\",\"workerVersion\":\"test\",\"implementation\":\"go\",\"supportedTransports\":[\"SSH\"]}"
                                                .getBytes(StandardCharsets.UTF_8);
                                exchange.sendResponseHeaders(200, body.length);
                                try (OutputStream os = exchange.getResponseBody()) {
                                    os.write(body);
                                }
                                return;
                            }
                            if ("/v1/probe".equals(path)) {
                                receivedNonce.set(
                                        exchange.getRequestHeaders().getFirst("X-GNM-Nonce"));
                                exchange.getResponseHeaders()
                                        .set("Content-Type", "application/json");
                                byte[] body =
                                        "{\"osFacts\":{\"os.id\":\"debian\"}}"
                                                .getBytes(StandardCharsets.UTF_8);
                                exchange.sendResponseHeaders(200, body.length);
                                try (OutputStream os = exchange.getResponseBody()) {
                                    os.write(body);
                                }
                            }
                        });
        try {
            PkgWorkerClient strictClient =
                    new PkgWorkerClient(
                            vault,
                            new CredentialResolver(),
                            new ObjectMapper(),
                            "https://127.0.0.1:" + certAndServer.port(),
                            SECRET,
                            (dev, actualFp) -> {},
                            true);
            var res = strictClient.probeDevice(buildDevice(true), Map.of());
            assertEquals("debian", res.response().osFacts().get("os.id"));
            assertNotNull(receivedNonce.get());
        } finally {
            certAndServer.close();
        }
    }

    @Test
    void pinnedWorkerTrustManagerRejectsClientAuthAndMalformedServerChains() {
        AtomicReference<String> observed = new AtomicReference<>();
        PkgWorkerClient.PinnedWorkerTrustManager tm =
                new PkgWorkerClient.PinnedWorkerTrustManager(observed);

        assertThrows(
                java.security.cert.CertificateException.class,
                () -> tm.checkClientTrusted(null, "ECDHE_ECDSA"));
        assertThrows(
                java.security.cert.CertificateException.class,
                () -> tm.checkClientTrusted(null, "ECDHE_ECDSA", (java.net.Socket) null));
        assertThrows(
                java.security.cert.CertificateException.class,
                () -> tm.checkClientTrusted(null, "ECDHE_ECDSA", (javax.net.ssl.SSLEngine) null));
        assertThrows(
                java.security.cert.CertificateException.class,
                () -> tm.checkServerTrusted(null, "ECDHE_ECDSA"));
        assertThrows(
                java.security.cert.CertificateException.class,
                () ->
                        tm.checkServerTrusted(
                                new java.security.cert.X509Certificate[0], "ECDHE_ECDSA"));
        assertEquals(0, tm.getAcceptedIssuers().length);
    }

    @Test
    void executesInventoryUpdateCheckNdjsonPatchStreamCancelHealthAndFingerprintEndpoints() {
        VaultEngine vault = mock(VaultEngine.class);
        when(vault.isUnsealed()).thenReturn(true);
        when(vault.decrypt(any(), any()))
                .thenAnswer(inv -> "ssh-private-key".getBytes(StandardCharsets.UTF_8));

        mockServer.createContext(
                "/v1/health",
                ex -> {
                    byte[] b =
                            "{\"status\":\"OK\",\"contractVersion\":\"1.0\",\"workerVersion\":\"1.0\",\"implementation\":\"go\",\"supportedTransports\":[\"SSH\"]}"
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, b.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(b);
                    }
                });
        mockServer.createContext(
                "/v1/ssh/fingerprint",
                ex -> {
                    byte[] b =
                            ("{\"host\":\"10.0.0.15\",\"port\":22,\"keyType\":\"ssh-ed25519\",\"fingerprintSha256\":\""
                                            + TRUSTED_FP
                                            + "\"}")
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, b.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(b);
                    }
                });
        mockServer.createContext(
                "/v1/inventory",
                ex -> {
                    byte[] b =
                            "{\"packages\":[],\"totalParsed\":0,\"durationMs\":12}"
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, b.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(b);
                    }
                });
        mockServer.createContext(
                "/v1/updates/check",
                ex -> {
                    byte[] b =
                            "{\"updates\":[],\"rebootRequired\":false,\"durationMs\":25}"
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, b.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(b);
                    }
                });
        mockServer.createContext(
                "/v1/patch/execute",
                ex -> {
                    byte[] b =
                            ("{\"type\":\"STDOUT\",\"line\":\"upgrading...\",\"exitCode\":null,\"rebootRequired\":null}\n\n"
                                            + "{\"type\":\"EXIT\",\"line\":null,\"exitCode\":0,\"rebootRequired\":false}\n")
                                    .getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/x-ndjson");
                    ex.sendResponseHeaders(200, b.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(b);
                    }
                });
        mockServer.createContext(
                "/v1/executions/",
                ex -> {
                    byte[] b = "{\"cancelled\":true}".getBytes(StandardCharsets.UTF_8);
                    ex.getResponseHeaders().set("Content-Type", "application/json");
                    ex.sendResponseHeaders(200, b.length);
                    try (OutputStream os = ex.getResponseBody()) {
                        os.write(b);
                    }
                });

        PkgWorkerClient client =
                new PkgWorkerClient(
                        vault,
                        new CredentialResolver(),
                        new ObjectMapper(),
                        baseUrl,
                        SECRET,
                        (device, actualFp) -> {});
        client.setMaxConcurrentCallsForTest(4);
        assertEquals(4, client.getMaxConcurrentCalls());

        assertEquals("OK", client.getHealth().status());
        assertEquals("OK", client.getHealthWithBaseUrlForTest(baseUrl + "/").status());
        client.resetResilienceStateForTest();
        assertEquals(TRUSTED_FP, client.fetchSshFingerprint("10.0.0.15", 22).fingerprintSha256());

        PhysicalDevice dev = buildDevice(true);
        var privilege = new PrivilegeSpec("NONE", null, null, List.of());
        var lock = new LockSpec(List.of(), null, 1, List.of(1));
        var inv =
                client.collectInventory(
                        dev,
                        Map.of(),
                        Map.of("os.id", "debian"),
                        new InventorySpec(
                                "dpkg-query", false, 30, "TAB_DELIMITED", Map.of(), null),
                        privilege,
                        null);
        assertEquals(List.of(), inv.response().packages());
        assertEquals(12, inv.response().durationMs());

        var upd =
                client.checkUpdates(
                        dev,
                        Map.of(),
                        true,
                        new UpdateCheckSpec(
                                "apt-get update",
                                false,
                                "apt-get -s upgrade",
                                false,
                                List.of(0),
                                List.of(),
                                30,
                                "REGEX_MULTILINE",
                                Map.of()),
                        privilege,
                        lock);
        assertEquals(0, upd.response().updates().size());

        List<String> frameTypes = new java.util.ArrayList<>();
        client.executePatchStreaming(
                UUID.randomUUID(),
                dev,
                Map.of(),
                "FULL_UPGRADE",
                List.of(),
                new PatchExecSpec(
                        null,
                        null,
                        "apt-get upgrade -y",
                        null,
                        null,
                        "test -f /var/run/reboot-required",
                        List.of(0),
                        false,
                        Map.of(),
                        60,
                        30),
                privilege,
                lock,
                frame -> frameTypes.add(frame.type()));
        assertEquals(List.of("STDOUT", "EXIT"), frameTypes);

        assertTrue(client.cancelExecution(UUID.randomUUID()).cancelled());

        // Validation guards
        PhysicalDevice noCredDev = buildDevice(true);
        noCredDev.credentials = List.of();
        assertEquals(
                "MISSING_CREDENTIAL",
                assertThrows(
                                PkgWorkerException.class,
                                () -> client.probeDevice(noCredDev, Map.of()))
                        .errorCode());

        PhysicalDevice noSshDev = buildDevice(true);
        noSshDev.services = Set.of();
        assertEquals(
                "SSH_SERVICE_MISSING",
                assertThrows(PkgWorkerException.class, () -> client.probeDevice(noSshDev, Map.of()))
                        .errorCode());

        PhysicalDevice noIpDev = buildDevice(true);
        noIpDev.identities = Set.of();
        assertEquals(
                "DEVICE_NO_IP",
                assertThrows(PkgWorkerException.class, () -> client.probeDevice(noIpDev, Map.of()))
                        .errorCode());

        when(vault.isUnsealed()).thenReturn(false);
        assertEquals(
                "VAULT_SEALED",
                assertThrows(PkgWorkerException.class, () -> client.probeDevice(dev, Map.of()))
                        .errorCode());
    }
}
