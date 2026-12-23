package com.gnm.service;

import com.gnm.dto.TerminalSessionDto;
import io.quarkus.websockets.next.WebSocketConnection;
import jakarta.enterprise.context.ApplicationScoped;
import java.io.OutputStream;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.atomic.AtomicReference;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.core.CoreModuleProperties;
import org.jboss.logging.Logger;

@ApplicationScoped
public class TerminalSessionManager {

    private static final Logger log = Logger.getLogger(TerminalSessionManager.class);

    private final Map<String, TerminalSession> sessions = new ConcurrentHashMap<>();

    public static void configureKeepAlive(SshClient client) {
        CoreModuleProperties.HEARTBEAT_INTERVAL.set(client, Duration.ofSeconds(15));
        CoreModuleProperties.HEARTBEAT_REQUEST.set(client, "keepalive@openssh.com");
        CoreModuleProperties.IDLE_TIMEOUT.set(client, Duration.ofHours(4));
        CoreModuleProperties.NIO2_READ_TIMEOUT.set(client, Duration.ofHours(4));
    }

    public TerminalSession getSession(String sessionId) {
        if (sessionId == null) {
            return null;
        }
        return sessions.get(sessionId);
    }

    public TerminalSession findActiveSession(UUID deviceId, UUID credentialId) {
        if (deviceId == null || credentialId == null) {
            return null;
        }
        for (TerminalSession session : sessions.values()) {
            if (session.isActive()
                    && deviceId.equals(session.getDeviceId())
                    && credentialId.equals(session.getCredentialId())) {
                return session;
            }
        }
        return null;
    }

    public TerminalSession findByConnectionId(String connectionId) {
        if (connectionId == null) {
            return null;
        }
        for (TerminalSession session : sessions.values()) {
            WebSocketConnection conn = session.getAttachedConnection();
            if (conn != null && connectionId.equals(conn.id())) {
                return session;
            }
        }
        return null;
    }

    public void registerSession(TerminalSession session) {
        sessions.put(session.getId(), session);
        log.infof(
                "Registered terminal session %s for device %s",
                session.getId(), session.getDeviceId());
    }

    public void detachConnection(WebSocketConnection connection) {
        if (connection == null) {
            return;
        }
        for (TerminalSession session : sessions.values()) {
            session.detach(connection);
        }
    }

    public boolean terminateSession(String sessionId) {
        TerminalSession session = sessions.remove(sessionId);
        if (session != null) {
            log.infof("Terminating terminal session %s", sessionId);
            session.terminate();
            return true;
        }
        return false;
    }

    public List<TerminalSessionDto> listSessions(UUID deviceId) {
        List<TerminalSessionDto> list = new ArrayList<>();
        // Clean up completed/inactive sessions during list
        sessions.entrySet().removeIf(entry -> !entry.getValue().isActive());

        for (TerminalSession s : sessions.values()) {
            if (deviceId == null || deviceId.equals(s.getDeviceId())) {
                list.add(
                        new TerminalSessionDto(
                                s.getId(),
                                s.getDeviceId(),
                                s.getCredentialId(),
                                s.getUsername(),
                                s.getIpAddress(),
                                s.getPort(),
                                s.getCreatedAt(),
                                s.getLastActiveAt(),
                                s.isAttached()));
            }
        }
        return list;
    }

    public static class TerminalSession {
        private final String id;
        private final UUID deviceId;
        private final UUID credentialId;
        private final String ownerUsername;
        private final String username;
        private final String ipAddress;
        private final int port;
        private final Instant createdAt;
        private volatile Instant lastActiveAt;

        private final SshClient client;
        private final ClientSession session;
        private final ChannelShell channel;
        private final OutputStream stdin;

        private final AtomicReference<WebSocketConnection> attachedConnection =
                new AtomicReference<>();
        private final StringBuilder historyBuffer = new StringBuilder();
        private static final int MAX_BUFFER_CHARS = 100_000;
        private volatile boolean closed = false;

        public TerminalSession(
                String id,
                UUID deviceId,
                UUID credentialId,
                String ownerUsername,
                String username,
                String ipAddress,
                int port,
                SshClient client,
                ClientSession session,
                ChannelShell channel,
                OutputStream stdin) {
            this.id = id;
            this.deviceId = deviceId;
            this.credentialId = credentialId;
            this.ownerUsername = ownerUsername;
            this.username = username;
            this.ipAddress = ipAddress;
            this.port = port;
            this.createdAt = Instant.now();
            this.lastActiveAt = Instant.now();
            this.client = client;
            this.session = session;
            this.channel = channel;
            this.stdin = stdin;
        }

        public String getId() {
            return id;
        }

        public UUID getDeviceId() {
            return deviceId;
        }

        public UUID getCredentialId() {
            return credentialId;
        }

        public String getOwnerUsername() {
            return ownerUsername;
        }

        public boolean isOwnedBy(String actor) {
            return ownerUsername != null && ownerUsername.equals(actor);
        }

        public String getUsername() {
            return username;
        }

        public String getIpAddress() {
            return ipAddress;
        }

        public int getPort() {
            return port;
        }

        public Instant getCreatedAt() {
            return createdAt;
        }

        public Instant getLastActiveAt() {
            return lastActiveAt;
        }

        public ChannelShell getChannel() {
            return channel;
        }

        public OutputStream getStdin() {
            return stdin;
        }

        public WebSocketConnection getAttachedConnection() {
            return attachedConnection.get();
        }

        public boolean isAttached() {
            WebSocketConnection conn = attachedConnection.get();
            return conn != null && !conn.isClosed();
        }

        public boolean isActive() {
            return !closed
                    && channel != null
                    && channel.isOpen()
                    && session != null
                    && session.isOpen();
        }

        public synchronized void appendOutput(String chunk) {
            this.lastActiveAt = Instant.now();
            historyBuffer.append(chunk);
            if (historyBuffer.length() > MAX_BUFFER_CHARS) {
                historyBuffer.delete(0, historyBuffer.length() - MAX_BUFFER_CHARS);
            }
        }

        public synchronized String getHistory() {
            return historyBuffer.toString();
        }

        public void attach(WebSocketConnection conn) {
            this.lastActiveAt = Instant.now();
            WebSocketConnection old = attachedConnection.getAndSet(conn);
            if (old != null && !old.isClosed() && !old.id().equals(conn.id())) {
                try {
                    old.sendTextAndAwait("\r\n[Session attached from another client]\r\n");
                    old.close();
                } catch (Exception ignored) {
                }
            }

            String history = getHistory();
            if (!history.isEmpty()) {
                conn.sendTextAndAwait(history);
            }
        }

        public void detach(WebSocketConnection conn) {
            if (attachedConnection.compareAndSet(conn, null)) {
                this.lastActiveAt = Instant.now();
                log.infof(
                        "Detached connection %s from session %s (session remains active in background)",
                        conn.id(), id);
            }
        }

        public void terminate() {
            this.closed = true;
            WebSocketConnection conn = attachedConnection.getAndSet(null);
            if (conn != null && !conn.isClosed()) {
                try {
                    conn.sendTextAndAwait("\r\n[Session Terminated]\r\n");
                    conn.close();
                } catch (Exception ignored) {
                }
            }

            try {
                if (stdin != null) stdin.close();
            } catch (Exception ignored) {
            }
            try {
                if (channel != null) channel.close(true);
            } catch (Exception ignored) {
            }
            try {
                if (session != null) session.close(true);
            } catch (Exception ignored) {
            }
            try {
                if (client != null) client.stop();
            } catch (Exception ignored) {
            }
        }
    }
}
