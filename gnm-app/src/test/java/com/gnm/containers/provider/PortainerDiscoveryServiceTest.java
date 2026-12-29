package com.gnm.containers.provider;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.containers.tls.TlsTrustService;
import com.sun.net.httpserver.HttpServer;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.Executors;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

class PortainerDiscoveryServiceTest {

    private static HttpServer server;
    private static int port;

    @BeforeAll
    static void startMockPortainerStatus() throws Exception {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/api/status",
                exchange -> {
                    byte[] body =
                            """
                            {"Version":"2.21.4","InstanceID":"9f0a7e4b-1234-5678-90ab-cdef12345678"}
                            """
                                    .getBytes(StandardCharsets.UTF_8);
                    exchange.getResponseHeaders().add("Content-Type", "application/json");
                    exchange.sendResponseHeaders(200, body.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(body);
                    }
                });
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
        port = server.getAddress().getPort();
    }

    @AfterAll
    static void stopMock() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void probesPortainerStatusEndpointAndExtractsVersion() {
        PortainerDiscoveryService service =
                new PortainerDiscoveryService(new TlsTrustService(), new ObjectMapper());
        UUID devId = UUID.randomUUID();

        Optional<PortainerDiscoveryService.DiscoveredPortainerCandidate> candidate =
                service.probeTarget(
                        devId, "docker-host", "127.0.0.1", port, "http://127.0.0.1:" + port, false);

        assertTrue(candidate.isPresent());
        assertEquals("2.21.4", candidate.get().portainerVersion());
        assertTrue(candidate.get().confirmedPortainer());
        assertFalse(candidate.get().alreadyConfigured());
        assertEquals(devId, candidate.get().physicalDeviceId());
    }
}
