package com.gnm.pkgmgmt.client;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.model.Credential;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialCategory;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.VaultEngine;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class PkgWorkerConcurrencyLimitTest {

    private HttpServer server;

    @AfterEach
    void cleanup() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void globalConcurrencySemaphoreCapsParallelWorkerCalls() throws Exception {
        AtomicInteger inFlight = new AtomicInteger();
        AtomicInteger peakInFlight = new AtomicInteger();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/v1/probe",
                exchange -> {
                    int current = inFlight.incrementAndGet();
                    peakInFlight.accumulateAndGet(current, Math::max);
                    try {
                        Thread.sleep(100);
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                    } finally {
                        inFlight.decrementAndGet();
                    }
                    byte[] body =
                            "{\"osFacts\":{\"os\":\"linux\"},\"verifyResults\":{\"os\":true}}"
                                    .getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                });
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();

        VaultEngine vaultEngine = mock(VaultEngine.class);
        when(vaultEngine.isUnsealed()).thenReturn(true);
        when(vaultEngine.decrypt(any(), any()))
                .thenReturn("secret".getBytes(StandardCharsets.UTF_8));

        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        PkgWorkerClient client =
                new PkgWorkerClient(
                        vaultEngine,
                        new CredentialResolver(),
                        new ObjectMapper(),
                        baseUrl,
                        "0123456789abcdef0123456789abcdef",
                        (d, fp) -> {},
                        false,
                        "ca");
        client.setMaxConcurrentCallsForTest(2);

        PhysicalDevice device = buildTrustedDevice();
        CountDownLatch startGate = new CountDownLatch(1);
        List<Future<Boolean>> futures = new ArrayList<>();
        try (var exec = Executors.newVirtualThreadPerTaskExecutor()) {
            for (int i = 0; i < 6; i++) {
                futures.add(
                        exec.submit(
                                () -> {
                                    startGate.await();
                                    var res = client.probeDevice(device, Map.of("os", "uname"));
                                    return res.response() != null
                                            && Boolean.TRUE.equals(
                                                    res.response().verifyResults().get("os"));
                                }));
            }
            startGate.countDown();
            for (Future<Boolean> f : futures) {
                assertTrue(f.get());
            }
        }

        assertEquals(2, client.getMaxConcurrentCalls());
        assertTrue(
                peakInFlight.get() <= 2 && peakInFlight.get() >= 1,
                "Expected peak concurrent worker calls in [1..2], got " + peakInFlight.get());
    }

    private PhysicalDevice buildTrustedDevice() {
        PhysicalDevice dev = new PhysicalDevice();
        dev.id = UUID.randomUUID();
        dev.displayName = "concurrency-host";
        dev.deviceType = DeviceType.SERVER;
        dev.status = DeviceStatus.ONLINE;
        dev.firstSeen = Instant.now();
        dev.lastSeen = Instant.now();

        NetworkIdentity id = new NetworkIdentity();
        id.id = UUID.randomUUID();
        id.physicalDevice = dev;
        id.ipAddress = "192.168.1.55";
        id.macAddress = "AA:BB:CC:DD:EE:55";
        id.current = true;
        id.firstSeen = Instant.now();
        id.lastSeen = Instant.now();
        dev.identities.add(id);

        NetworkService svc = new NetworkService();
        svc.id = UUID.randomUUID();
        svc.physicalDevice = dev;
        svc.label = "SSH";
        svc.serviceType = "SSH";
        svc.protocol = "TCP";
        svc.port = 22;
        svc.sshHostKey = "SHA256:trustedKey123";
        svc.sshHostKeyTrusted = true;
        svc.firstSeen = Instant.now();
        svc.lastSeen = Instant.now();
        dev.services.add(svc);

        Credential cred = new Credential();
        cred.id = UUID.randomUUID();
        cred.physicalDevice = dev;
        cred.label = "SSH";
        cred.credentialType = CredentialType.PASSWORD;
        cred.username = "ops";
        cred.encryptedPayload = new byte[] {1, 2, 3};
        cred.noncePayload = new byte[] {4, 5, 6};
        cred.createdAt = Instant.now();
        cred.updatedAt = Instant.now();
        cred.categories.add(CredentialCategory.PKG_MANAGEMENT);
        dev.credentials.add(cred);

        return dev;
    }
}
