package com.gnm.pkgmgmt;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.model.Credential;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialCategory;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.pkgmgmt.client.CredentialResolver;
import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.PkgWorkerException;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.HealthResponse;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.LockSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PatchExecSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PrivilegeSpec;
import com.gnm.pkgmgmt.vulnerability.OsvApiVulnerabilityProvider;
import com.gnm.pkgmgmt.vulnerability.VulnerabilityProvider.AdvisoryMatch;
import com.gnm.pkgmgmt.vulnerability.VulnerabilityProvider.PackageQueryKey;
import com.gnm.service.VaultEngine;
import com.sun.net.httpserver.HttpServer;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class FaultToleranceResilienceTest {

    @Inject OsvApiVulnerabilityProvider osvProvider;
    @Inject PkgWorkerClient pkgWorkerClient;
    @Inject VaultEngine vaultEngine;
    @Inject CredentialResolver credentialResolver;
    @Inject ObjectMapper objectMapper;

    @TempDir Path tempVaultDir;

    private HttpServer mockServer;
    private String baseUrl;

    @BeforeEach
    void setupServer() throws IOException {
        vaultEngine.resetForTest();
        vaultEngine.setVaultPathForTest(tempVaultDir.resolve(".vault_master"));
        mockServer = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        baseUrl = "http://127.0.0.1:" + mockServer.getAddress().getPort();
    }

    @AfterEach
    void teardown() {
        if (mockServer != null) {
            mockServer.stop(0);
        }
        osvProvider.resetResilienceStateForTest();
        pkgWorkerClient.resetResilienceStateForTest();
        vaultEngine.resetForTest();
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            Credential.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            PhysicalDevice.deleteAll();
                        });
    }

    @Test
    void osvProviderRetriesTransientServerErrorsAndTripsCircuitBreaker() throws Exception {
        AtomicInteger attempts = new AtomicInteger();
        mockServer.createContext(
                "/v1/querybatch",
                exchange -> {
                    int call = attempts.incrementAndGet();
                    if (call <= 2) {
                        byte[] err = "{\"error\":\"temp\"}".getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(503, err.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(err);
                        }
                        return;
                    }
                    byte[] ok =
                            "{\"results\":[{\"vulns\":[{\"id\":\"GHSA-test-retry-1\"}]}]}"
                                    .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, ok.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(ok);
                    }
                });
        mockServer.start();

        osvProvider.setBaseUrlForTest(baseUrl);
        PackageQueryKey key = new PackageQueryKey("Debian", "openssl", "3.0.0-1");
        Map<PackageQueryKey, List<AdvisoryMatch>> res = osvProvider.queryBatch(List.of(key));

        assertEquals(3, attempts.get(), "Transient 503 must be retried twice before succeeding");
        assertTrue(res.containsKey(key));
        assertEquals("GHSA-test-retry-1", res.get(key).getFirst().advisoryId());

        // Now force persistent failures to trip circuit breaker
        attempts.set(0);
        mockServer.removeContext("/v1/querybatch");
        mockServer.createContext(
                "/v1/querybatch",
                exchange -> {
                    attempts.incrementAndGet();
                    byte[] err = "{\"error\":\"down\"}".getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(503, err.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(err);
                    }
                });

        for (int i = 0; i < 6; i++) {
            osvProvider.queryBatch(List.of(key));
        }
        int callsBeforeOpen = attempts.get();
        osvProvider.queryBatch(List.of(key));
        assertEquals(
                callsBeforeOpen,
                attempts.get(),
                "Open circuit breaker must short-circuit without calling dead OSV upstream");
    }

    @Test
    void pkgWorkerRetriesHealthOnlyNeverRetriesHostKeyMismatchOrPatchExecute() {
        AtomicInteger healthAttempts = new AtomicInteger();
        AtomicInteger probeAttempts = new AtomicInteger();
        AtomicInteger patchAttempts = new AtomicInteger();

        mockServer.createContext(
                "/v1/health",
                exchange -> {
                    if (healthAttempts.incrementAndGet() <= 2) {
                        byte[] err = "unavailable".getBytes(StandardCharsets.UTF_8);
                        exchange.sendResponseHeaders(503, err.length);
                        try (OutputStream os = exchange.getResponseBody()) {
                            os.write(err);
                        }
                        return;
                    }
                    byte[] ok =
                            "{\"status\":\"ok\",\"version\":\"1.0\"}"
                                    .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, ok.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(ok);
                    }
                });
        mockServer.createContext(
                "/v1/probe",
                exchange -> {
                    probeAttempts.incrementAndGet();
                    byte[] err =
                            "{\"errorCode\":\"HOST_KEY_MISMATCH\",\"message\":\"changed\",\"actualFingerprint\":\"SHA256:bad\"}"
                                    .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(502, err.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(err);
                    }
                });
        mockServer.createContext(
                "/v1/patch/execute",
                exchange -> {
                    patchAttempts.incrementAndGet();
                    byte[] err =
                            "{\"errorCode\":\"WORKER_UNAVAILABLE\",\"message\":\"busy\"}"
                                    .getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(503, err.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(err);
                    }
                });
        mockServer.start();

        PkgWorkerClient localClient =
                new PkgWorkerClient(
                        vaultEngine,
                        credentialResolver,
                        objectMapper,
                        baseUrl,
                        "0123456789abcdef0123456789abcdef",
                        (dev, fp) -> {},
                        false,
                        "ca");

        HealthResponse health = pkgWorkerClient.getHealthWithBaseUrlForTest(baseUrl);
        assertEquals("ok", health.status());
        assertEquals(3, healthAttempts.get(), "Idempotent GET /v1/health must retry transient 503");

        UUID devId = seedTrustedDevice();
        PhysicalDevice device =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice d = PhysicalDevice.findById(devId);
                                    d.identities.size();
                                    d.services.size();
                                    d.credentials.size();
                                    return d;
                                });

        PkgWorkerException mismatchEx =
                assertThrows(
                        PkgWorkerException.class,
                        () -> localClient.probeDevice(device, Map.of("os", "uname")));
        assertEquals("HOST_KEY_MISMATCH", mismatchEx.errorCode());
        assertEquals(
                1,
                probeAttempts.get(),
                "HOST_KEY_MISMATCH must fail fast on attempt #1 and never retry");

        PkgWorkerException patchEx =
                assertThrows(
                        PkgWorkerException.class,
                        () ->
                                localClient.executePatchStreaming(
                                        UUID.randomUUID(),
                                        device,
                                        Map.of(),
                                        "SECURITY_ONLY",
                                        List.of(),
                                        new PatchExecSpec(
                                                null,
                                                null,
                                                "apt-get upgrade -y",
                                                "apt-get upgrade -y",
                                                "apt-get install -y",
                                                null,
                                                List.of(),
                                                true,
                                                Map.of(),
                                                120,
                                                30),
                                        new PrivilegeSpec("SUDO", "root", null, List.of()),
                                        new LockSpec(List.of(), null, 0, List.of()),
                                        frame -> {}));
        assertFalse(patchEx.getMessage().isBlank());
        assertEquals(
                1,
                patchAttempts.get(),
                "Non-idempotent /v1/patch/execute must never automatically retry");
    }

    private UUID seedTrustedDevice() {
        return QuarkusTransaction.requiringNew()
                .call(
                        () -> {
                            Credential.deleteAll();
                            NetworkService.deleteAll();
                            NetworkIdentity.deleteAll();
                            PhysicalDevice.deleteAll();

                            if (!vaultEngine.isInitialized()) {
                                vaultEngine.initializeVault("test_passcode");
                            } else if (!vaultEngine.isUnsealed()) {
                                vaultEngine.unsealVault("test_passcode");
                            }

                            PhysicalDevice dev = new PhysicalDevice();
                            dev.displayName = "ft-host";
                            dev.deviceType = DeviceType.SERVER;
                            dev.status = DeviceStatus.ONLINE;
                            dev.firstSeen = Instant.now();
                            dev.lastSeen = Instant.now();
                            dev.persist();

                            NetworkIdentity id = new NetworkIdentity();
                            id.physicalDevice = dev;
                            id.ipAddress = "192.168.1.44";
                            id.macAddress = "AA:BB:CC:DD:EE:44";
                            id.current = true;
                            id.firstSeen = Instant.now();
                            id.lastSeen = Instant.now();
                            id.persist();

                            NetworkService svc = new NetworkService();
                            svc.physicalDevice = dev;
                            svc.label = "SSH";
                            svc.serviceType = "SSH";
                            svc.protocol = "TCP";
                            svc.port = 22;
                            svc.sshHostKey = "SHA256:trustedKey123";
                            svc.sshHostKeyTrusted = true;
                            svc.firstSeen = Instant.now();
                            svc.lastSeen = Instant.now();
                            svc.persist();

                            VaultEngine.EncryptedRecord enc =
                                    vaultEngine.encrypt("pw".getBytes(StandardCharsets.UTF_8));
                            Credential cred = new Credential();
                            cred.physicalDevice = dev;
                            cred.label = "SSH";
                            cred.credentialType = CredentialType.PASSWORD;
                            cred.username = "ops";
                            cred.encryptedPayload = enc.ciphertext;
                            cred.noncePayload = enc.iv;
                            cred.createdAt = Instant.now();
                            cred.updatedAt = Instant.now();
                            cred.categories.add(CredentialCategory.PKG_MANAGEMENT);
                            cred.persist();

                            return dev.id;
                        });
    }
}
