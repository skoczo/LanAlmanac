package com.gnm.resource;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.auth.AccessPolicy;
import com.gnm.auth.AuthTicketService;
import com.gnm.auth.Permissions;
import com.gnm.dto.AuthTicket;
import com.gnm.fingerprint.FingerprintEngine.DeviceEvent;
import com.gnm.model.ThreatEvent;
import io.quarkus.websockets.next.*;
import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.ObservesAsync;
import jakarta.inject.Inject;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicLong;
import org.jboss.logging.Logger;

@WebSocket(path = "/ws/events")
@ApplicationScoped
public class EventWebSocket {

    private static final Logger LOG = Logger.getLogger(EventWebSocket.class);
    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final int CLIENT_QUEUE_CAPACITY = 64;

    private final AuthTicketService authTicketService;
    private final AccessPolicy accessPolicy;
    private final Map<String, ClientChannel> channels = new ConcurrentHashMap<>();
    private final AtomicLong droppedEvents = new AtomicLong();

    private static final class ClientChannel {
        final WebSocketConnection conn;
        final AuthTicket ticket;
        final LinkedBlockingQueue<String> queue = new LinkedBlockingQueue<>(CLIENT_QUEUE_CAPACITY);
        final AtomicBoolean closed = new AtomicBoolean(false);
        final java.util.concurrent.atomic.AtomicReference<Thread> drainerThread =
                new java.util.concurrent.atomic.AtomicReference<>();

        ClientChannel(WebSocketConnection conn, AuthTicket ticket) {
            this.conn = conn;
            this.ticket = ticket;
        }
    }

    @Inject
    public EventWebSocket(AuthTicketService authTicketService, AccessPolicy accessPolicy) {
        this.authTicketService = authTicketService;
        this.accessPolicy = accessPolicy;
    }

    @PreDestroy
    void shutdownChannels() {
        for (ClientChannel channel : channels.values()) {
            closeChannel(channel);
        }
        channels.clear();
    }

    @OnOpen
    public void onOpen(WebSocketConnection conn) {
        String query = conn.handshakeRequest() != null ? conn.handshakeRequest().query() : null;
        String ticketToken = extractParam(query, "ticket");
        Optional<AuthTicket> ticket =
                authTicketService.consume(ticketToken, AuthTicket.PURPOSE_WS_EVENTS, null);
        if (ticket.isEmpty()) {
            LOG.warnf("Rejected unauthenticated /ws/events handshake: %s", conn.id());
            conn.closeAndAwait();
            return;
        }
        LOG.infof("WebSocket connection opened by %s: %s", ticket.get().username(), conn.id());
        registerChannel(conn, ticket.get());
    }

    @OnClose
    public void onClose(WebSocketConnection conn) {
        LOG.info("WebSocket connection closed: " + conn.id());
        ClientChannel removed = channels.remove(conn.id());
        if (removed != null) {
            closeChannel(removed);
        }
    }

    void registerAuthenticatedConnectionForTest(WebSocketConnection conn, AuthTicket ticket) {
        registerChannel(conn, ticket);
    }

    void unregisterConnectionForTest(WebSocketConnection conn) {
        if (conn == null) {
            return;
        }
        ClientChannel removed = channels.remove(conn.id());
        if (removed != null) {
            closeChannel(removed);
        }
    }

    public long getDroppedEventsCount() {
        return droppedEvents.get();
    }

    private void registerChannel(WebSocketConnection conn, AuthTicket ticket) {
        ClientChannel channel = new ClientChannel(conn, ticket);
        ClientChannel previous = channels.put(conn.id(), channel);
        if (previous != null) {
            closeChannel(previous);
        }
        channel.drainerThread.set(Thread.startVirtualThread(() -> drainChannel(channel)));
    }

    private void closeChannel(ClientChannel channel) {
        channel.closed.set(true);
        channel.queue.clear();
        Thread t = channel.drainerThread.get();
        if (t != null) {
            t.interrupt();
        }
    }

    private void drainChannel(ClientChannel channel) {
        try {
            while (!channel.closed.get()) {
                String payload = channel.queue.take();
                if (channel.closed.get()) {
                    break;
                }
                channel.conn.sendTextAndAwait(payload);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            LOG.debugf("Closing WebSocket drainer %s: %s", channel.conn.id(), e.getMessage());
            channels.remove(channel.conn.id(), channel);
            channel.closed.set(true);
        }
    }

    private void enqueue(ClientChannel channel, String payload) {
        if (channel.closed.get()) {
            return;
        }
        if (!channel.queue.offer(payload)) {
            channel.queue.poll();
            droppedEvents.incrementAndGet();
            if (!channel.queue.offer(payload)) {
                droppedEvents.incrementAndGet();
            }
        }
    }

    public boolean canDeliverDeviceEvent(AuthTicket ticket, String deviceIdStr) {
        if (ticket == null) {
            return false;
        }
        if (deviceIdStr == null || deviceIdStr.isBlank()) {
            return accessPolicy == null
                    || (ticket.roles() != null && ticket.roles().contains(Permissions.ROLE_ADMIN));
        }
        try {
            UUID deviceId = UUID.fromString(deviceIdStr);
            return accessPolicy.can(
                    ticket.username(), ticket.roles(), Permissions.DEVICE_VIEW, deviceId);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    public void onDeviceEventAsync(@ObservesAsync DeviceEvent event) {
        broadcastDeviceEvent(event);
    }

    private void broadcastDeviceEvent(DeviceEvent event) {
        LOG.info("Observing DeviceEvent: " + event.type + " for device: " + event.displayName);
        try {
            String json = MAPPER.writeValueAsString(event);
            for (ClientChannel channel : channels.values()) {
                if (canDeliverDeviceEvent(channel.ticket, event.deviceId)) {
                    enqueue(channel, json);
                }
            }
        } catch (Exception e) {
            LOG.error("Failed to broadcast device event over WebSocket", e);
        }
    }

    public void onThreatEvent(@ObservesAsync ThreatEvent threat) {
        LOG.info("Observing ThreatEvent: " + threat.description);
        try {
            var payload = new java.util.HashMap<String, String>();
            payload.put("type", "ALARM");
            payload.put("message", threat.description);
            payload.put("severity", threat.severity);
            String json = MAPPER.writeValueAsString(payload);
            String threatDevId =
                    threat.physicalDeviceId != null ? threat.physicalDeviceId.toString() : null;
            for (ClientChannel channel : channels.values()) {
                if (canDeliverDeviceEvent(channel.ticket, threatDevId)) {
                    enqueue(channel, json);
                }
            }
        } catch (Exception e) {
            LOG.error("Failed to broadcast threat event over WebSocket", e);
        }
    }

    public static class DiscoveryActivityEvent {
        public String type = "ACTIVITY";
        public String action;
        public String ipAddress;
        public String details;
        public String displayName;
        public String timestamp = Instant.now().toString();

        public DiscoveryActivityEvent() {}

        public DiscoveryActivityEvent(
                String action, String ipAddress, String details, String displayName) {
            this.action = action;
            this.ipAddress = ipAddress;
            this.details = details;
            this.displayName = displayName;
        }
    }

    public void onDiscoveryActivity(@ObservesAsync DiscoveryActivityEvent event) {
        try {
            String json = MAPPER.writeValueAsString(event);
            for (ClientChannel channel : channels.values()) {
                enqueue(channel, json);
            }
        } catch (Exception e) {
            LOG.error("Failed to broadcast discovery activity event", e);
        }
    }

    private static String extractParam(String query, String name) {
        if (query == null || query.isBlank()) {
            return null;
        }
        for (String pair : query.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length == 2 && parts[0].equalsIgnoreCase(name)) {
                return URLDecoder.decode(parts[1], StandardCharsets.UTF_8);
            }
        }
        return null;
    }
}
