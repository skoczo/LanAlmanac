package com.gnm.resource;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.auth.AccessGrant;
import com.gnm.auth.AuthTicketService;
import com.gnm.auth.Permissions;
import com.gnm.dto.AuthTicket;
import com.gnm.fingerprint.FingerprintEngine;
import com.gnm.model.Credential;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.VaultEngine;
import io.quarkus.test.common.http.TestHTTPResource;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.WebSocket;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.CompletionStage;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.LinkedBlockingQueue;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class WebSocketSecurityTest {

    @TestHTTPResource("/ws/events")
    URI eventsUri;

    @TestHTTPResource("/ws/terminal")
    URI terminalUri;

    @Inject AuthTicketService ticketService;
    @Inject VaultEngine vaultEngine;
    @Inject Event<FingerprintEngine.DeviceEvent> deviceEventBroadcaster;

    private UUID deviceId;
    private UUID credentialId;

    static class RecordingListener implements WebSocket.Listener {
        final BlockingQueue<String> messages = new LinkedBlockingQueue<>();
        final CountDownLatch closed = new CountDownLatch(1);

        @Override
        public CompletionStage<?> onText(WebSocket webSocket, CharSequence data, boolean last) {
            messages.add(data.toString());
            return WebSocket.Listener.super.onText(webSocket, data, last);
        }

        @Override
        public CompletionStage<?> onClose(WebSocket webSocket, int statusCode, String reason) {
            closed.countDown();
            return WebSocket.Listener.super.onClose(webSocket, statusCode, reason);
        }

        @Override
        public void onError(WebSocket webSocket, Throwable error) {
            closed.countDown();
        }
    }

    @BeforeEach
    @Transactional
    void setup() {
        AccessGrant.deleteAll();
        NetworkService.deleteAll();
        Credential.deleteAll();
        NetworkIdentity.deleteAll();
        PhysicalDevice.deleteAll();

        AccessGrant viewerGrant = new AccessGrant();
        viewerGrant.subjectType = AccessGrant.SubjectType.USER;
        viewerGrant.subjectId = "viewer";
        viewerGrant.scopeType = AccessGrant.ScopeType.ALL;
        viewerGrant.permissions = Set.of(Permissions.DEVICE_VIEW);
        viewerGrant.createdBy = "test";
        viewerGrant.createdAt = Instant.now();
        viewerGrant.persist();

        if (!vaultEngine.isInitialized()) {
            vaultEngine.initializeVault("test_passcode");
        } else if (!vaultEngine.isUnsealed() && !vaultEngine.unsealVault("test_passcode")) {
            new java.io.File("keys/.vault_master").delete();
            vaultEngine.initializeVault("test_passcode");
        }

        PhysicalDevice device = new PhysicalDevice();
        device.displayName = "WS Target";
        device.deviceType = DeviceType.SERVER;
        device.firstSeen = Instant.now();
        device.lastSeen = Instant.now();
        device.status = DeviceStatus.ONLINE;
        device.persist();
        deviceId = device.id;

        NetworkIdentity id = new NetworkIdentity();
        id.physicalDevice = device;
        id.ipAddress = "192.168.1.99";
        id.macAddress = "aa:bb:cc:dd:ee:99";
        id.firstSeen = Instant.now();
        id.lastSeen = Instant.now();
        id.current = true;
        id.persist();

        VaultEngine.EncryptedRecord enc =
                vaultEngine.encrypt("pass".getBytes(StandardCharsets.UTF_8));
        Credential cred = new Credential();
        cred.physicalDevice = device;
        cred.label = "SSH";
        cred.credentialType = CredentialType.PASSWORD;
        cred.username = "ops";
        cred.encryptedPayload = enc.ciphertext;
        cred.noncePayload = enc.iv;
        cred.createdAt = Instant.now();
        cred.updatedAt = Instant.now();
        cred.persist();
        credentialId = cred.id;
    }

    @Test
    void eventsWebSocketRejectsAnonymousAndReceivesOnlyWithValidTicket() throws Exception {
        String baseWs = eventsUri.toString().replace("http://", "ws://");

        // No ticket -> closed, no events leaked
        RecordingListener anonListener = new RecordingListener();
        HttpClient.newHttpClient()
                .newWebSocketBuilder()
                .buildAsync(URI.create(baseWs), anonListener)
                .join();
        assertTrue(
                anonListener.closed.await(3, TimeUnit.SECONDS), "Anonymous /ws/events must close");

        // Valid ticket -> stays open and receives events
        AuthTicket valid =
                ticketService.issue(
                        "viewer", Set.of("gnm-viewer"), AuthTicket.PURPOSE_WS_EVENTS, null);
        RecordingListener authListener = new RecordingListener();
        WebSocket authWs =
                HttpClient.newHttpClient()
                        .newWebSocketBuilder()
                        .buildAsync(URI.create(baseWs + "?ticket=" + valid.token()), authListener)
                        .join();

        Thread.sleep(150);
        deviceEventBroadcaster.fireAsync(
                new FingerprintEngine.DeviceEvent(
                        "STATUS_CHANGE", deviceId.toString(), "SecretHost", "ONLINE", "10.99.0.1"));

        long deadlineNanos = System.nanoTime() + TimeUnit.SECONDS.toNanos(5);
        boolean foundSecretHost = false;
        while (System.nanoTime() < deadlineNanos) {
            String msg = authListener.messages.poll(500, TimeUnit.MILLISECONDS);
            if (msg != null && msg.contains("SecretHost")) {
                foundSecretHost = true;
                break;
            }
        }
        assertTrue(
                foundSecretHost, "Authenticated /ws/events socket must receive SecretHost event");
        assertTrue(anonListener.messages.isEmpty(), "Anonymous socket must never receive events");
        authWs.sendClose(WebSocket.NORMAL_CLOSURE, "done").join();
    }

    @Test
    void terminalWebSocketRejectsMissingOrMismatchedTicketWithoutDbWrites() throws Exception {
        String baseWs =
                terminalUri.toString().replace("http://", "ws://")
                        + "/"
                        + deviceId
                        + "/"
                        + credentialId;

        // 1. No ticket -> closed, zero NetworkService rows written
        RecordingListener noTicketListener = new RecordingListener();
        HttpClient.newHttpClient()
                .newWebSocketBuilder()
                .buildAsync(URI.create(baseWs), noTicketListener)
                .join();
        assertTrue(noTicketListener.closed.await(3, TimeUnit.SECONDS));

        // 2. Wrong purpose ticket -> closed
        AuthTicket wrongPurpose =
                ticketService.issue(
                        "operator", Set.of("gnm-operator"), AuthTicket.PURPOSE_WS_EVENTS, null);
        RecordingListener wrongPurposeListener = new RecordingListener();
        HttpClient.newHttpClient()
                .newWebSocketBuilder()
                .buildAsync(
                        URI.create(baseWs + "?ticket=" + wrongPurpose.token()),
                        wrongPurposeListener)
                .join();
        assertTrue(wrongPurposeListener.closed.await(3, TimeUnit.SECONDS));

        // 3. Wrong deviceId ticket -> closed
        AuthTicket wrongDevice =
                ticketService.issue(
                        "operator",
                        Set.of("gnm-operator"),
                        AuthTicket.PURPOSE_WS_TERMINAL,
                        UUID.randomUUID().toString());
        RecordingListener wrongDeviceListener = new RecordingListener();
        HttpClient.newHttpClient()
                .newWebSocketBuilder()
                .buildAsync(
                        URI.create(baseWs + "?ticket=" + wrongDevice.token()), wrongDeviceListener)
                .join();
        assertTrue(wrongDeviceListener.closed.await(3, TimeUnit.SECONDS));

        // 4. Viewer role ticket -> closed (only operator/admin allowed for terminal)
        AuthTicket viewerTicket =
                ticketService.issue(
                        "viewer",
                        Set.of("gnm-viewer"),
                        AuthTicket.PURPOSE_WS_TERMINAL,
                        deviceId.toString());
        RecordingListener viewerListener = new RecordingListener();
        HttpClient.newHttpClient()
                .newWebSocketBuilder()
                .buildAsync(URI.create(baseWs + "?ticket=" + viewerTicket.token()), viewerListener)
                .join();
        assertTrue(viewerListener.closed.await(3, TimeUnit.SECONDS));

        assertEquals(
                0L,
                NetworkService.count(),
                "Rejected WebSocket handshakes must never create NetworkService rows");
    }
}
