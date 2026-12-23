package com.gnm.resource;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.auth.AuthTicketService;
import com.gnm.auth.Permissions;
import com.gnm.dto.AuthTicket;
import com.gnm.model.Credential;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.CredentialType;
import com.gnm.ports.SshKeyLoader;
import com.gnm.service.TerminalSessionManager;
import com.gnm.service.TerminalSessionManager.TerminalSession;
import com.gnm.service.VaultEngine;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.websockets.next.OnClose;
import io.quarkus.websockets.next.OnOpen;
import io.quarkus.websockets.next.OnTextMessage;
import io.quarkus.websockets.next.PathParam;
import io.quarkus.websockets.next.WebSocket;
import io.quarkus.websockets.next.WebSocketConnection;
import jakarta.inject.Inject;
import java.io.IOException;
import java.io.OutputStream;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.EnumSet;
import java.util.UUID;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.channel.ChannelShell;
import org.apache.sshd.client.channel.ClientChannelEvent;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.digest.BuiltinDigests;
import org.jboss.logging.Logger;

@WebSocket(path = "/ws/terminal/{deviceId}/{credentialId}")
@SuppressWarnings({"java:S6906", "java:S2095"})
public class TerminalWebSocket {

    private static final Logger log = Logger.getLogger(TerminalWebSocket.class);

    private final VaultEngine vaultEngine;
    private final jakarta.enterprise.event.Event<ThreatEvent> threatBroadcaster;
    private final TerminalSessionManager sessionManager;
    private final AuthTicketService authTicketService;

    @org.eclipse.microprofile.config.inject.ConfigProperty(
            name = "gnm.ssh.e2e-subnet-rewrite",
            defaultValue = "false")
    boolean e2eSubnetRewrite;

    @org.eclipse.microprofile.config.inject.ConfigProperty(name = "gnm.ssh.host-override")
    java.util.Optional<String> sshHostOverride;

    @org.eclipse.microprofile.config.inject.ConfigProperty(name = "gnm.ssh.port-override")
    java.util.Optional<String> sshPortOverride;

    @Inject com.gnm.ports.SshConnector sshConnector;
    @Inject com.gnm.audit.AuditService auditService;
    @Inject com.gnm.auth.AccessPolicy accessPolicy;

    private static final ObjectMapper mapper = new ObjectMapper();

    private static class SetupResult {
        String ipAddress;
        String username;
        Integer port;
        byte[] encryptedPayload;
        byte[] noncePayload;
        CredentialType credentialType;
        UUID serviceId;
        String sshHostKey;
        Boolean sshHostKeyTrusted;
        UUID physicalDeviceId;
    }

    @Inject
    public TerminalWebSocket(
            VaultEngine vaultEngine,
            jakarta.enterprise.event.Event<ThreatEvent> threatBroadcaster,
            TerminalSessionManager sessionManager,
            AuthTicketService authTicketService) {
        this.vaultEngine = vaultEngine;
        this.threatBroadcaster = threatBroadcaster;
        this.sessionManager = sessionManager;
        this.authTicketService = authTicketService;
    }

    @OnOpen
    public void onOpen(
            WebSocketConnection connection,
            @PathParam("deviceId") String deviceIdStr,
            @PathParam("credentialId") String credentialIdStr) {
        UUID deviceId;
        UUID credentialId;
        try {
            deviceId = UUID.fromString(deviceIdStr);
            credentialId = UUID.fromString(credentialIdStr);
        } catch (IllegalArgumentException e) {
            connection.sendTextAndAwait("Error: Invalid device or credential ID format.\r\n");
            connection.closeAndAwait();
            return;
        }

        String query =
                connection.handshakeRequest() != null
                        ? connection.handshakeRequest().query()
                        : null;
        String ticketToken = extractParam(query, "ticket");
        AuthTicket ticket =
                authTicketService
                        .consume(ticketToken, AuthTicket.PURPOSE_WS_TERMINAL, deviceIdStr)
                        .orElse(null);
        if (ticket == null || !hasTerminalRole(ticket)) {
            log.warnf(
                    "Rejected unauthorized terminal WebSocket handshake for device %s",
                    deviceIdStr);
            auditService.recordSystem(
                    ticket != null ? ticket.username() : "anonymous",
                    "TERMINAL_OPEN",
                    "DEVICE",
                    deviceIdStr,
                    "DENIED",
                    "UNAUTHORIZED",
                    null);
            connection.sendTextAndAwait("Error: Unauthorized or expired terminal ticket.\r\n");
            connection.closeAndAwait();
            return;
        }
        if (accessPolicy != null
                && (!accessPolicy.can(
                                ticket.username(),
                                ticket.roles(),
                                Permissions.DEVICE_TERMINAL,
                                deviceId)
                        || !accessPolicy.can(
                                ticket.username(),
                                ticket.roles(),
                                Permissions.CREDENTIAL_USE,
                                deviceId))) {
            log.warnf(
                    "Rejected out-of-scope terminal WebSocket for %s on device %s",
                    ticket.username(), deviceIdStr);
            auditService.recordSystem(
                    ticket.username(),
                    "TERMINAL_OPEN",
                    "DEVICE",
                    deviceIdStr,
                    "DENIED",
                    "FORBIDDEN",
                    null);
            connection.sendTextAndAwait("Error: Access denied for this device.\r\n");
            connection.closeAndAwait();
            return;
        }

        final String ownerUsername = ticket.username();

        log.infof(
                "Terminal WebSocket opened by %s for device %s, credential %s",
                ticket.username(), deviceIdStr, credentialIdStr);

        String requestedSessionId = extractParam(query, "sessionId");
        boolean forceNew = "true".equalsIgnoreCase(extractParam(query, "new"));
        boolean isAdmin = ticket.roles().contains(Permissions.ROLE_ADMIN);

        if (requestedSessionId != null && !requestedSessionId.isBlank()) {
            TerminalSession existing = sessionManager.getSession(requestedSessionId);
            if (existing != null
                    && existing.isActive()
                    && deviceId.equals(existing.getDeviceId())
                    && (isAdmin || existing.isOwnedBy(ticket.username()))) {
                log.infof(
                        "Attaching WebSocket %s to requested session %s",
                        connection.id(), existing.getId());
                existing.attach(connection);
                return;
            }
        }

        if (!forceNew) {
            TerminalSession existing = sessionManager.findActiveSession(deviceId, credentialId);
            if (existing != null
                    && existing.isActive()
                    && (isAdmin || existing.isOwnedBy(ticket.username()))) {
                log.infof(
                        "Attaching WebSocket %s to existing active session %s",
                        connection.id(), existing.getId());
                existing.attach(connection);
                return;
            }
        }

        if (!vaultEngine.isUnsealed()) {
            connection.sendTextAndAwait("Error: Vault is sealed.\r\n");
            connection.close();
            return;
        }

        SetupResult result = null;
        try {
            result =
                    QuarkusTransaction.requiringNew()
                            .call(
                                    () -> {
                                        PhysicalDevice device = PhysicalDevice.findById(deviceId);
                                        if (device == null) {
                                            return null;
                                        }

                                        Credential cred = Credential.findById(credentialId);
                                        if (cred == null
                                                || !cred.physicalDevice.id.equals(device.id)) {
                                            return null;
                                        }

                                        String ipAddress =
                                                device.identities.stream()
                                                        .filter(id -> id.current)
                                                        .map(id -> id.ipAddress)
                                                        .findFirst()
                                                        .orElse(null);

                                        if (ipAddress == null) {
                                            return null;
                                        }

                                        int port = cred.port != null ? cred.port : 22;
                                        NetworkService targetService = null;
                                        for (NetworkService svc : device.services) {
                                            if (svc.port != null
                                                    && svc.port == port
                                                    && "SSH".equalsIgnoreCase(svc.serviceType)) {
                                                targetService = svc;
                                                break;
                                            }
                                        }
                                        if (targetService == null) {
                                            targetService = new NetworkService();
                                            targetService.physicalDevice = device;
                                            targetService.serviceType = "SSH";
                                            targetService.protocol = "TCP";
                                            targetService.port = port;
                                            targetService.label = "SSH (" + port + ")";
                                            targetService.firstSeen = Instant.now();
                                            targetService.lastSeen = Instant.now();
                                            targetService.persist();
                                            device.services.add(targetService);
                                        }

                                        SetupResult r = new SetupResult();
                                        r.ipAddress = ipAddress;
                                        r.username = cred.username;
                                        r.port = port;
                                        r.encryptedPayload = cred.encryptedPayload;
                                        r.noncePayload = cred.noncePayload;
                                        r.credentialType = cred.credentialType;
                                        r.serviceId = targetService.id;
                                        r.sshHostKey = targetService.sshHostKey;
                                        r.sshHostKeyTrusted = targetService.sshHostKeyTrusted;
                                        r.physicalDeviceId = device.id;
                                        return r;
                                    });
        } catch (Exception e) {
            log.error("Error setting up terminal session", e);
        }

        if (result == null) {
            auditService.recordSystem(
                    ownerUsername,
                    "TERMINAL_OPEN",
                    "DEVICE",
                    deviceId.toString(),
                    "ERROR",
                    "SETUP_FAILED",
                    null);
            connection.sendTextAndAwait(
                    "Error: Could not initialize session. Check device, credentials, and IP.\r\n");
            connection.close();
            return;
        }

        final SetupResult finalResult = result;
        final String newSessionId = UUID.randomUUID().toString();
        final String finalOwnerUsername = ownerUsername;
        auditService.recordSystem(
                finalOwnerUsername,
                "TERMINAL_OPEN",
                "DEVICE",
                deviceId.toString(),
                "SUCCESS",
                null,
                java.util.Map.of(
                        "credentialId", credentialId.toString(), "sessionId", newSessionId));

        log.infof(
                "Starting SSH virtual thread for device %s (IP: %s, session: %s)",
                deviceIdStr, finalResult.ipAddress, newSessionId);
        Thread.startVirtualThread(
                () ->
                        connectSsh(
                                connection,
                                finalResult,
                                deviceId,
                                credentialId,
                                newSessionId,
                                finalOwnerUsername));
    }

    private void connectSsh(
            WebSocketConnection connection,
            SetupResult ctx,
            UUID deviceId,
            UUID credentialId,
            String sessionId,
            String ownerUsername) {
        SshClient client = null;
        try {
            org.apache.sshd.client.keyverifier.ServerKeyVerifier verifier =
                    (clientSession, remoteAddress, serverKey) -> {
                        try {
                            String fingerprint =
                                    KeyUtils.getFingerPrint(BuiltinDigests.sha256, serverKey);
                            log.infof("Received server key fingerprint: %s", fingerprint);

                            if (ctx.sshHostKey == null || ctx.sshHostKey.isEmpty()) {
                                QuarkusTransaction.requiringNew()
                                        .run(
                                                () -> {
                                                    NetworkService s =
                                                            NetworkService.findById(ctx.serviceId);
                                                    if (s == null) {
                                                        throw new RuntimeException(
                                                                "NetworkService not found");
                                                    }
                                                    s.sshHostKey = fingerprint;
                                                    s.sshHostKeyTrusted = false;
                                                    s.persist();
                                                });

                                connection.sendTextAndAwait(
                                        "\r\n[Security] First time connecting to this host.\r\n");
                                connection.sendTextAndAwait(
                                        "[Security] Host Key Fingerprint: " + fingerprint + "\r\n");
                                connection.sendTextAndAwait(
                                        "[Security] Please explicitly trust this key in the UI before connecting.\r\n");
                                return false;
                            }

                            if (!ctx.sshHostKey.equals(fingerprint)) {
                                connection.sendTextAndAwait(
                                        "\r\n[CRITICAL WARNING] REMOTE HOST IDENTIFICATION HAS CHANGED!\r\n");
                                connection.sendTextAndAwait(
                                        "IT IS POSSIBLE THAT SOMEONE IS DOING SOMETHING NASTY!\r\n");
                                connection.sendTextAndAwait("Expected: " + ctx.sshHostKey + "\r\n");
                                connection.sendTextAndAwait("Received: " + fingerprint + "\r\n");

                                QuarkusTransaction.requiringNew()
                                        .run(
                                                () -> {
                                                    String desc =
                                                            "SSH Host Key mutation detected! Remote host identification has changed. Key: "
                                                                    + fingerprint;
                                                    ThreatEvent existing =
                                                            ThreatEvent.find(
                                                                            "physicalDeviceId = ?1 and description = ?2 and resolved = false",
                                                                            ctx.physicalDeviceId,
                                                                            desc)
                                                                    .firstResult();
                                                    if (existing != null) {
                                                        existing.detectedAt = Instant.now();
                                                        existing.persist();
                                                        threatBroadcaster.fire(existing);
                                                    } else {
                                                        ThreatEvent threat = new ThreatEvent();
                                                        threat.severity = "HIGH";
                                                        threat.description = desc;
                                                        threat.physicalDeviceId =
                                                                ctx.physicalDeviceId;
                                                        threat.ipAddress = ctx.ipAddress;
                                                        threat.detectedAt = Instant.now();
                                                        threat.persist();
                                                        threatBroadcaster.fire(threat);
                                                    }
                                                });

                                return false;
                            }

                            if (ctx.sshHostKeyTrusted == null || !ctx.sshHostKeyTrusted) {
                                connection.sendTextAndAwait(
                                        "\r\n[Security] Host key is known but NOT TRUSTED.\r\n");
                                connection.sendTextAndAwait(
                                        "[Security] Please explicitly trust this key in the UI before connecting.\r\n");
                                return false;
                            }

                            return true;
                        } catch (Exception e) {
                            log.error("Exception in ServerKeyVerifier", e);
                            return false;
                        }
                    };
            client = sshConnector.createClient(verifier);
            TerminalSessionManager.configureKeepAlive(client);
            client.start();

            int port = ctx.port != null ? ctx.port : 22;
            String connectHost = ctx.ipAddress;
            if (sshHostOverride.isPresent() && !sshHostOverride.get().isBlank()) {
                connectHost = sshHostOverride.get().trim();
            } else if (e2eSubnetRewrite
                    && connectHost != null
                    && connectHost.startsWith("192.168.")) {
                connectHost = "172.17.0.1";
            }
            if (sshPortOverride.isPresent() && !sshPortOverride.get().isBlank()) {
                port = Integer.parseInt(sshPortOverride.get().trim());
            }

            log.infof("Connecting to %s@%s:%d", ctx.username, connectHost, port);
            connection.sendTextAndAwait(
                    String.format(
                            "Connecting to %s@%s port %d...\r\n", ctx.username, connectHost, port));

            ClientSession session =
                    sshConnector.connect(
                            client,
                            ctx.username,
                            connectHost,
                            port,
                            java.time.Duration.ofMillis(10000));

            byte[] decryptedBytes;
            try {
                decryptedBytes = vaultEngine.decrypt(ctx.encryptedPayload, ctx.noncePayload);
            } catch (Exception e) {
                connection.sendTextAndAwait(
                        "\r\n[CRITICAL ERROR] Failed to decrypt credential payload.\r\n");
                throw new RuntimeException("Decryption failed", e);
            }

            try {
                if (ctx.credentialType == CredentialType.PASSWORD) {
                    session.addPasswordIdentity(new String(decryptedBytes, StandardCharsets.UTF_8));
                } else if (ctx.credentialType == CredentialType.SSH_KEY) {
                    for (java.security.KeyPair kp : SshKeyLoader.loadKeyPairs(decryptedBytes)) {
                        session.addPublicKeyIdentity(kp);
                    }
                }
            } finally {
                java.util.Arrays.fill(decryptedBytes, (byte) 0);
            }

            session.auth().verify(10000);
            log.info("Session authenticated successfully");

            ChannelShell channel = session.createShellChannel();
            channel.setPtyType("xterm");
            channel.setPtyColumns(80);
            channel.setPtyLines(24);

            java.io.PipedOutputStream pout = new java.io.PipedOutputStream();
            java.io.PipedInputStream pin = new java.io.PipedInputStream(pout);
            channel.setIn(pin);

            TerminalSession termSession =
                    new TerminalSession(
                            sessionId,
                            deviceId,
                            credentialId,
                            ownerUsername,
                            ctx.username,
                            connectHost,
                            port,
                            client,
                            session,
                            channel,
                            pout);

            OutputStream wsOut =
                    new OutputStream() {
                        @Override
                        public void write(int b) throws IOException {
                            write(new byte[] {(byte) b}, 0, 1);
                        }

                        @Override
                        public void write(byte[] b, int off, int len) throws IOException {
                            String chunk = new String(b, off, len, StandardCharsets.UTF_8);
                            termSession.appendOutput(chunk);
                            WebSocketConnection attached = termSession.getAttachedConnection();
                            if (attached != null && !attached.isClosed()) {
                                try {
                                    attached.sendTextAndAwait(chunk);
                                } catch (Exception ex) {
                                    termSession.detach(attached);
                                }
                            }
                        }
                    };

            channel.setOut(wsOut);
            channel.setErr(wsOut);

            channel.open().verify(10000);
            log.infof("Shell channel opened successfully for session %s", sessionId);

            sessionManager.registerSession(termSession);
            termSession.attach(connection);

            // Announce session ID so frontend can reconnect or manage it
            connection.sendTextAndAwait(
                    String.format("{\"type\":\"session_id\",\"sessionId\":\"%s\"}\r\n", sessionId));

            // Wait for channel to close
            channel.waitFor(EnumSet.of(ClientChannelEvent.CLOSED), 0);
            log.infof("Channel closed for session %s", sessionId);

            sessionManager.terminateSession(sessionId);

        } catch (Exception e) {
            log.error("SSH connection failed", e);
            try {
                connection.sendTextAndAwait("\r\nSSH Error: " + e.getMessage() + "\r\n");
                connection.close();
            } catch (Exception ignored) {
            }
            if (client != null) {
                try {
                    client.stop();
                } catch (Exception ignored) {
                }
            }
        }
    }

    @OnTextMessage
    public void onMessage(String message, WebSocketConnection connection) {
        TerminalSession session = sessionManager.findByConnectionId(connection.id());

        if (message.startsWith("{")) {
            try {
                JsonNode node = mapper.readTree(message);
                String type = node.path("type").asText("");

                if ("ping".equals(type)) {
                    connection.sendTextAndAwait("{\"type\":\"pong\"}");
                    return;
                }

                if ("detach".equals(type)) {
                    sessionManager.detachConnection(connection);
                    connection.close();
                    return;
                }

                if ("terminate".equals(type)) {
                    if (session != null) {
                        sessionManager.terminateSession(session.getId());
                    } else {
                        connection.close();
                    }
                    return;
                }

                if ("resize".equals(type) && session != null && session.getChannel() != null) {
                    int cols = node.path("cols").asInt(80);
                    int rows = node.path("rows").asInt(24);
                    session.getChannel().sendWindowChange(cols, rows, 0, 0);
                    return;
                }

                if ("input".equals(type) && session != null && session.getStdin() != null) {
                    String data = node.path("data").asText("");
                    session.getStdin().write(data.getBytes(StandardCharsets.UTF_8));
                    session.getStdin().flush();
                    return;
                }
            } catch (Exception e) {
                log.error("Failed to process JSON message on terminal WebSocket", e);
            }
        }

        // Direct raw input
        if (session != null && session.getStdin() != null) {
            try {
                session.getStdin().write(message.getBytes(StandardCharsets.UTF_8));
                session.getStdin().flush();
            } catch (Exception e) {
                log.error("Failed to write to SSH stream", e);
            }
        }
    }

    @OnClose
    public void onClose(WebSocketConnection connection) {
        sessionManager.detachConnection(connection);
    }

    private static String extractParam(String query, String name) {
        if (query == null || query.isBlank()) {
            return null;
        }
        for (String pair : query.split("&")) {
            String[] parts = pair.split("=", 2);
            if (parts.length == 2 && parts[0].equalsIgnoreCase(name)) {
                return java.net.URLDecoder.decode(parts[1], StandardCharsets.UTF_8);
            }
        }
        return null;
    }

    private static boolean hasTerminalRole(AuthTicket ticket) {
        return ticket.roles() != null
                && (ticket.roles().contains(Permissions.ROLE_ADMIN)
                        || ticket.roles().contains(Permissions.ROLE_OPERATOR));
    }
}
