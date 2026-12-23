package com.gnm.fingerprint.probes;

import jakarta.annotation.PreDestroy;
import jakarta.enterprise.context.ApplicationScoped;
import java.util.List;
import java.util.concurrent.locks.ReentrantLock;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.session.ClientSession;
import org.apache.sshd.common.AttributeRepository;
import org.apache.sshd.common.config.keys.KeyUtils;
import org.apache.sshd.common.digest.BuiltinDigests;
import org.jboss.logging.Logger;

/**
 * SSH Public Host Key Fingerprint Probe.
 *
 * <p>Connects to open SSH ports (22, 2222, 2223, 2224) using a shared Apache Mina SSHD client.
 * Intercepts the server's public key during key exchange (KEX) using a custom {@code
 * ServerKeyVerifier}, computes the SHA-256 host key fingerprint, and appends it to {@code
 * candidate.sshHostKeys}. Closes sessions asynchronously via {@link #awaitSshFuture} instead of
 * {@code try-with-resources} {@code Closeable.close()} so Java 21 virtual threads never pin on
 * {@code DefaultSshFuture.await0()}'s {@code synchronized Object.wait()}. Priority 20.
 */
@ApplicationScoped
public class SshHostKeyProbe implements NetworkProbe {
    private static final Logger LOG = Logger.getLogger(SshHostKeyProbe.class);

    private static final AttributeRepository.AttributeKey<String> CAPTURED_HOST_KEY =
            new AttributeRepository.AttributeKey<>();

    private final ReentrantLock clientLock = new ReentrantLock();
    private final java.util.concurrent.atomic.AtomicReference<SshClient> sharedClient =
            new java.util.concurrent.atomic.AtomicReference<>();

    private SshClient getOrStartClient() {
        SshClient existing = sharedClient.get();
        if (existing != null
                && existing.isStarted()
                && !existing.isClosing()
                && !existing.isClosed()) {
            return existing;
        }
        clientLock.lock();
        try {
            existing = sharedClient.get();
            if (existing != null
                    && existing.isStarted()
                    && !existing.isClosing()
                    && !existing.isClosed()) {
                return existing;
            }
            SshClient client = SshClient.setUpDefaultClient();
            client.setServerKeyVerifier(
                    (clientSession, remoteAddress, serverKey) -> {
                        String fingerprint =
                                KeyUtils.getFingerPrint(BuiltinDigests.sha256, serverKey);
                        clientSession.setAttribute(CAPTURED_HOST_KEY, fingerprint);
                        return false; // Intentionally abort session after capturing server key
                    });
            client.start();
            sharedClient.set(client);
            return client;
        } finally {
            clientLock.unlock();
        }
    }

    @PreDestroy
    void shutdownClient() {
        clientLock.lock();
        try {
            SshClient client = sharedClient.getAndSet(null);
            if (client != null) {
                awaitSshFuture(client.close(true), 2000);
            }
        } finally {
            clientLock.unlock();
        }
    }

    @Override
    public int getTimeoutMs() {
        return 10000;
    }

    @Override
    public int getPriority() {
        return 20;
    }

    @Override
    public boolean isHostnameProbe() {
        return false;
    }

    @Override
    public void execute(ProbeContext context) throws Exception {
        List<Integer> portsToTry =
                context.getOpenPorts().isEmpty()
                        ? new java.util.ArrayList<>(List.of(22))
                        : new java.util.ArrayList<>(context.getOpenPorts());

        String targetHost = context.getIpAddress();
        if (Boolean.getBoolean("forceNetworkScan") && System.getProperty("test.ssh.host") != null) {
            targetHost = System.getProperty("test.ssh.host");
        }
        if (System.getProperty("test.ssh.port") != null) {
            try {
                int testPort = Integer.parseInt(System.getProperty("test.ssh.port"));
                if (!portsToTry.contains(testPort)) {
                    portsToTry.add(0, testPort);
                }
            } catch (NumberFormatException e) {
                LOG.debug("Invalid test.ssh.port property, ignoring override");
            }
        }

        for (Integer port : portsToTry) {
            if (port == 22
                    || port == 2222
                    || port == 2223
                    || port == 2224
                    || Boolean.getBoolean("forceNetworkScan")) {
                if (!isTcpPortOpen(targetHost, port, 500)) {
                    LOG.debugf(
                            "SSH port %d not open/reachable on %s within 500ms; skipping SSH handshake",
                            port, targetHost);
                    continue;
                }
                SshClient client = getOrStartClient();
                var connectFuture = client.connect("fakeuser", targetHost, port);
                awaitSshFuture(connectFuture, 5000);
                ClientSession session =
                        connectFuture.isConnected() ? connectFuture.getSession() : null;
                if (session == null) {
                    if (!connectFuture.isDone()) {
                        connectFuture.cancel();
                    }
                    Throwable err = connectFuture.getException();
                    LOG.debugf(
                            "SSH connect did not complete on %s:%d: %s",
                            targetHost, port, err != null ? err.getMessage() : "timeout");
                    continue;
                }
                String key = null;
                try {
                    var authFuture = session.auth();
                    awaitSshFuture(authFuture, 5000);
                    key = session.getAttribute(CAPTURED_HOST_KEY);
                } catch (Exception e) {
                    key = session.getAttribute(CAPTURED_HOST_KEY);
                    if (e instanceof java.net.ConnectException
                            || e instanceof java.net.SocketTimeoutException
                            || e instanceof java.net.NoRouteToHostException) {
                        LOG.debugf(
                                "No SSH service or unreachable on port %d: %s",
                                port, e.getMessage());
                    } else if (e instanceof org.apache.sshd.common.SshException
                            && e.getMessage() != null
                            && e.getMessage().contains("Server key did not validate")) {
                        LOG.debugf(
                                "Captured SSH key and intentionally aborted connection on port %d",
                                port);
                    } else {
                        LOG.warnf(
                                "Unexpected exception during SSH probe on port %d: %s",
                                port, e.getMessage(), e);
                    }
                } finally {
                    if (key == null) {
                        key = session.getAttribute(CAPTURED_HOST_KEY);
                    }
                    awaitSshFuture(session.close(true), 1000);
                }
                if (key != null && !key.isEmpty()) {
                    context.getCandidate().sshHostKeys.add(key);
                }
            }
        }
    }

    private static boolean isTcpPortOpen(String host, int port, int timeoutMs) {
        try (java.net.Socket socket = new java.net.Socket()) {
            socket.connect(new java.net.InetSocketAddress(host, port), timeoutMs);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    /**
     * Awaits a Mina SSHD future via CompletableFuture (LockSupport.parkNanos) instead of
     * SshFuture.verify()/await() (which uses synchronized Object.wait and pins Java 21 virtual
     * threads).
     */
    private static <F extends org.apache.sshd.common.future.SshFuture<F>> void awaitSshFuture(
            F future, long timeoutMs) {
        if (future == null) {
            return;
        }
        java.util.concurrent.CompletableFuture<F> cf =
                new java.util.concurrent.CompletableFuture<>();
        future.addListener(cf::complete);
        try {
            cf.get(timeoutMs, java.util.concurrent.TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception ignored) {
            // Timeout or execution failure handled by caller inspecting future state
        }
    }
}
