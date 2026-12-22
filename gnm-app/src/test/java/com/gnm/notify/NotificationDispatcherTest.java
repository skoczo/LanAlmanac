package com.gnm.notify;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.time.Clock;
import java.time.Instant;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.Test;

class NotificationDispatcherTest {

    private HttpServer server;

    @AfterEach
    void teardown() {
        if (server != null) {
            server.stop(0);
        }
    }

    @Test
    void dispatchesToEnabledSinksIsolatesFailuresAndRateLimitsDuplicates() throws Exception {
        AtomicInteger webhookCalls = new AtomicInteger();
        AtomicInteger ntfyCalls = new AtomicInteger();
        List<String> webhookBodies = new CopyOnWriteArrayList<>();
        List<String> ntfyTitles = new CopyOnWriteArrayList<>();

        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext(
                "/webhook",
                exchange -> {
                    webhookCalls.incrementAndGet();
                    webhookBodies.add(
                            new String(
                                    exchange.getRequestBody().readAllBytes(),
                                    StandardCharsets.UTF_8));
                    byte[] ok = "{\"ok\":true}".getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, ok.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(ok);
                    }
                });
        server.createContext(
                "/ntfy-topic",
                exchange -> {
                    ntfyCalls.incrementAndGet();
                    ntfyTitles.add(exchange.getRequestHeaders().getFirst("Title"));
                    byte[] ok = "ok".getBytes(StandardCharsets.UTF_8);
                    exchange.sendResponseHeaders(200, ok.length);
                    try (OutputStream os = exchange.getResponseBody()) {
                        os.write(ok);
                    }
                });
        server.start();

        String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
        WebhookNotificationSink webhookSink =
                new WebhookNotificationSink(true, baseUrl + "/webhook");
        NtfyNotificationSink ntfySink = new NtfyNotificationSink(true, baseUrl, "ntfy-topic");
        NotificationSink failingSink =
                new NotificationSink() {
                    @Override
                    public String name() {
                        return "broken-sink";
                    }

                    @Override
                    public boolean isEnabled() {
                        return true;
                    }

                    @Override
                    public void send(NotificationMessage message) throws Exception {
                        throw new IOException("sink down");
                    }
                };

        NotificationDispatcher dispatcher =
                new NotificationDispatcher(
                        List.of(failingSink, webhookSink, ntfySink), Clock.systemUTC());

        NotificationMessage msg =
                new NotificationMessage(
                        "THREAT_DETECTED",
                        "HIGH",
                        "Rogue MAC detected",
                        "Unexpected MAC AA:BB:CC:DD:EE:FF on 192.168.1.44",
                        "dev-1",
                        Instant.now());

        dispatcher.dispatch(msg);
        assertEquals(1, webhookCalls.get());
        assertEquals(1, ntfyCalls.get());
        assertTrue(webhookBodies.getFirst().contains("Rogue MAC detected"));
        assertEquals("Rogue MAC detected", ntfyTitles.getFirst());
        assertEquals(2, dispatcher.getDispatchedCount());
        assertEquals(1, dispatcher.getFailedCount());

        // Duplicate within 60s cooldown must be rate-limited
        dispatcher.dispatch(msg);
        assertEquals(1, webhookCalls.get());
        assertEquals(1, ntfyCalls.get());
        assertEquals(1, dispatcher.getRateLimitedCount());

        assertThrows(
                IllegalArgumentException.class,
                () -> WebhookNotificationSink.validateUrl("file:///etc/passwd"));
        assertThrows(
                IllegalArgumentException.class,
                () -> WebhookNotificationSink.validateUrl("ftp://example.com/hook"));
    }
}
