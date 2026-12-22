package com.gnm.resource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.gnm.auth.AccessPolicy;
import com.gnm.auth.AuthTicketService;
import com.gnm.auth.Permissions;
import com.gnm.dto.AuthTicket;
import com.gnm.fingerprint.FingerprintEngine.DeviceEvent;
import io.quarkus.websockets.next.WebSocketConnection;
import jakarta.enterprise.event.Observes;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.time.Instant;
import java.util.List;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;

class EventWebSocketBackpressureTest {

    @Test
    void doesNotDuplicateDeviceEventObserversAndIsolatesSlowSubscribers() throws Exception {
        for (Method m : EventWebSocket.class.getDeclaredMethods()) {
            for (Parameter p : m.getParameters()) {
                assertEquals(
                        false,
                        p.isAnnotationPresent(Observes.class),
                        "EventWebSocket must not have synchronous @Observes duplicate handler: "
                                + m.getName());
            }
        }

        AuthTicketService tickets = mock(AuthTicketService.class);
        AccessPolicy policy = mock(AccessPolicy.class);
        when(policy.can(any(), any(), any(), any())).thenReturn(true);
        EventWebSocket ws = new EventWebSocket(tickets, policy);

        AuthTicket adminTicket =
                new AuthTicket(
                        "t1",
                        "admin",
                        Set.of(Permissions.ROLE_ADMIN),
                        AuthTicket.PURPOSE_WS_EVENTS,
                        null,
                        Instant.now().plusSeconds(30));

        CountDownLatch slowSendStarted = new CountDownLatch(1);
        CountDownLatch releaseSlowSend = new CountDownLatch(1);
        WebSocketConnection slowConn = mock(WebSocketConnection.class);
        when(slowConn.id()).thenReturn("slow-conn");
        doAnswer(
                        inv -> {
                            slowSendStarted.countDown();
                            releaseSlowSend.await(3, TimeUnit.SECONDS);
                            return null;
                        })
                .when(slowConn)
                .sendTextAndAwait(anyString());

        List<String> fastMessages = new CopyOnWriteArrayList<>();
        CountDownLatch fastReceivedAll = new CountDownLatch(80);
        WebSocketConnection fastConn = mock(WebSocketConnection.class);
        when(fastConn.id()).thenReturn("fast-conn");
        doAnswer(
                        inv -> {
                            fastMessages.add(inv.getArgument(0));
                            fastReceivedAll.countDown();
                            return null;
                        })
                .when(fastConn)
                .sendTextAndAwait(anyString());

        ws.registerAuthenticatedConnectionForTest(slowConn, adminTicket);
        ws.registerAuthenticatedConnectionForTest(fastConn, adminTicket);

        try {
            String devId = UUID.randomUUID().toString();
            for (int i = 0; i < 80; i++) {
                ws.onDeviceEventAsync(
                        new DeviceEvent(
                                "STATUS_CHANGE",
                                devId,
                                "host-" + i,
                                "ONLINE",
                                "192.168.1." + ((i % 200) + 1)));
            }

            assertTrue(
                    slowSendStarted.await(2, TimeUnit.SECONDS),
                    "Slow connection drainer should start");
            assertTrue(
                    fastReceivedAll.await(2, TimeUnit.SECONDS),
                    "Fast subscriber must receive all 80 events while slow subscriber is blocked; got "
                            + fastMessages.size());
            assertTrue(
                    ws.getDroppedEventsCount() > 0,
                    "Slow subscriber bounded queue (>64) must drop oldest events");
        } finally {
            releaseSlowSend.countDown();
            ws.unregisterConnectionForTest(slowConn);
            ws.unregisterConnectionForTest(fastConn);
        }
    }
}
