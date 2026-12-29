package com.gnm.pkgmgmt.client;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.model.Credential;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.CredentialType;
import com.gnm.pkgmgmt.client.CredentialResolver.ResolvedCandidate;
import com.gnm.pkgmgmt.client.dto.OciWorkerDtos;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.ApiError;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.AuthConfig;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.CancelResponse;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.HealthResponse;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.InventoryRequest;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.InventoryResponse;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.InventorySpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.LockSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PatchExecSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PatchExecuteRequest;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PatchStreamFrame;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.PrivilegeSpec;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.ProbeRequest;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.ProbeResponse;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.SshFingerprintRequest;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.SshFingerprintResponse;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.SshTarget;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.UpdateCheckRequest;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.UpdateCheckResponse;
import com.gnm.pkgmgmt.client.dto.WorkerContractDtos.UpdateCheckSpec;
import com.gnm.service.VaultEngine;
import io.quarkus.narayana.jta.QuarkusTransaction;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.CharBuffer;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.function.BiConsumer;
import java.util.function.Consumer;
import java.util.function.Function;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

@ApplicationScoped
public class PkgWorkerClient {

    private static final Logger log = Logger.getLogger(PkgWorkerClient.class);

    public record AuthenticatedCallResult<T>(
            T response,
            UUID credentialId,
            String credentialUsername,
            boolean usedFallback,
            String resolutionSource) {}

    private final VaultEngine vaultEngine;
    private final CredentialResolver credentialResolver;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;
    private volatile String baseUrl;
    private final String defaultBaseUrl;
    private final byte[] authSecret;
    private final BiConsumer<PhysicalDevice, String> hostKeyMismatchReporter;
    private final boolean requireTls;
    private final String tlsMode;
    private final java.util.concurrent.locks.ReentrantLock certVerifyLock =
            new java.util.concurrent.locks.ReentrantLock();
    private final java.util.concurrent.atomic.AtomicReference<String> observedPeerCertSha256 =
            new java.util.concurrent.atomic.AtomicReference<>();
    private volatile String verifiedPeerCertSha256;
    private volatile int maxConcurrentCalls;
    private final java.util.concurrent.atomic.AtomicReference<Semaphore> concurrencySemaphore =
            new java.util.concurrent.atomic.AtomicReference<>();

    @Inject jakarta.enterprise.inject.Instance<com.gnm.metrics.GnmMetrics> metricsInstance;

    @Inject PkgWorkerHealthDelegate healthDelegate;
    @Inject io.smallrye.faulttolerance.api.CircuitBreakerMaintenance circuitBreakerMaintenance;

    @Inject
    public PkgWorkerClient(
            VaultEngine vaultEngine,
            CredentialResolver credentialResolver,
            ObjectMapper objectMapper,
            @ConfigProperty(
                            name = "gnm.pkg-worker.base-url",
                            defaultValue = "https://pkg-worker:8081")
                    String baseUrl,
            @ConfigProperty(name = "gnm.pkg-worker.auth-secret", defaultValue = "")
                    String authSecret,
            @ConfigProperty(name = "gnm.pkg-worker.require-tls", defaultValue = "true")
                    boolean requireTls,
            @ConfigProperty(name = "gnm.pkg-worker.tls.mode", defaultValue = "pin") String tlsMode,
            @ConfigProperty(name = "gnm.pkg-worker.max-concurrent-calls", defaultValue = "8")
                    int maxConcurrentCalls,
            Event<ThreatEvent> threatBroadcaster) {
        this(
                vaultEngine,
                credentialResolver,
                objectMapper,
                baseUrl,
                authSecret,
                (device, actualFp) ->
                        recordHostKeyMismatchThreat(device, actualFp, threatBroadcaster),
                requireTls,
                tlsMode,
                maxConcurrentCalls);
    }

    public PkgWorkerClient(
            VaultEngine vaultEngine,
            CredentialResolver credentialResolver,
            ObjectMapper objectMapper,
            String baseUrl,
            String authSecret,
            BiConsumer<PhysicalDevice, String> hostKeyMismatchReporter) {
        this(
                vaultEngine,
                credentialResolver,
                objectMapper,
                baseUrl,
                authSecret,
                hostKeyMismatchReporter,
                false,
                "ca");
    }

    public PkgWorkerClient(
            VaultEngine vaultEngine,
            CredentialResolver credentialResolver,
            ObjectMapper objectMapper,
            String baseUrl,
            String authSecret,
            BiConsumer<PhysicalDevice, String> hostKeyMismatchReporter,
            boolean requireTls) {
        this(
                vaultEngine,
                credentialResolver,
                objectMapper,
                baseUrl,
                authSecret,
                hostKeyMismatchReporter,
                requireTls,
                "pin");
    }

    public PkgWorkerClient(
            VaultEngine vaultEngine,
            CredentialResolver credentialResolver,
            ObjectMapper objectMapper,
            String baseUrl,
            String authSecret,
            BiConsumer<PhysicalDevice, String> hostKeyMismatchReporter,
            boolean requireTls,
            String tlsMode) {
        this(
                vaultEngine,
                credentialResolver,
                objectMapper,
                baseUrl,
                authSecret,
                hostKeyMismatchReporter,
                requireTls,
                tlsMode,
                8);
    }

    public PkgWorkerClient(
            VaultEngine vaultEngine,
            CredentialResolver credentialResolver,
            ObjectMapper objectMapper,
            String baseUrl,
            String authSecret,
            BiConsumer<PhysicalDevice, String> hostKeyMismatchReporter,
            boolean requireTls,
            String tlsMode,
            int maxConcurrentCalls) {
        this.vaultEngine = vaultEngine;
        this.credentialResolver = credentialResolver;
        this.objectMapper = objectMapper;
        this.defaultBaseUrl =
                baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        this.baseUrl = this.defaultBaseUrl;
        this.authSecret = authSecret.getBytes(StandardCharsets.UTF_8);
        this.hostKeyMismatchReporter = hostKeyMismatchReporter;
        this.requireTls = requireTls;
        this.tlsMode = tlsMode == null || tlsMode.isBlank() ? "pin" : tlsMode.trim().toLowerCase();
        int effectiveMax = Math.max(1, maxConcurrentCalls);
        this.maxConcurrentCalls = effectiveMax;
        this.concurrencySemaphore.set(new Semaphore(effectiveMax, true));
        this.httpClient = buildHttpClient(this.baseUrl, this.tlsMode, this.observedPeerCertSha256);
    }

    static final class PinnedWorkerTrustManager extends javax.net.ssl.X509ExtendedTrustManager {
        private final java.util.concurrent.atomic.AtomicReference<String> observedPeerCertSha256;

        PinnedWorkerTrustManager(
                java.util.concurrent.atomic.AtomicReference<String> observedPeerCertSha256) {
            this.observedPeerCertSha256 = observedPeerCertSha256;
        }

        private void validateAndCaptureServerLeaf(
                java.security.cert.X509Certificate[] chain, String authType)
                throws java.security.cert.CertificateException {
            if (chain == null || chain.length == 0 || chain[0] == null) {
                throw new java.security.cert.CertificateException("Missing peer certificate");
            }
            if (authType == null || authType.isBlank()) {
                throw new java.security.cert.CertificateException(
                        "Missing TLS authentication type");
            }
            java.security.cert.X509Certificate leaf = chain[0];
            leaf.checkValidity();
            if (leaf.getSubjectX500Principal().equals(leaf.getIssuerX500Principal())) {
                try {
                    leaf.verify(leaf.getPublicKey());
                } catch (java.security.GeneralSecurityException e) {
                    throw new java.security.cert.CertificateException(
                            "Invalid self-signed peer certificate signature", e);
                }
            }
            try {
                byte[] digest =
                        java.security.MessageDigest.getInstance("SHA-256")
                                .digest(leaf.getEncoded());
                observedPeerCertSha256.set(java.util.HexFormat.of().formatHex(digest));
            } catch (Exception e) {
                throw new java.security.cert.CertificateException(
                        "Failed hashing peer certificate", e);
            }
        }

        @Override
        public void checkClientTrusted(java.security.cert.X509Certificate[] chain, String authType)
                throws java.security.cert.CertificateException {
            throw new java.security.cert.CertificateException(
                    "Client certificate authentication is not supported by PkgWorkerClient");
        }

        @Override
        public void checkServerTrusted(java.security.cert.X509Certificate[] chain, String authType)
                throws java.security.cert.CertificateException {
            validateAndCaptureServerLeaf(chain, authType);
        }

        @Override
        public void checkClientTrusted(
                java.security.cert.X509Certificate[] chain, String authType, java.net.Socket socket)
                throws java.security.cert.CertificateException {
            throw new java.security.cert.CertificateException(
                    "Client certificate authentication is not supported by PkgWorkerClient");
        }

        @Override
        public void checkServerTrusted(
                java.security.cert.X509Certificate[] chain, String authType, java.net.Socket socket)
                throws java.security.cert.CertificateException {
            validateAndCaptureServerLeaf(chain, authType);
        }

        @Override
        public void checkClientTrusted(
                java.security.cert.X509Certificate[] chain,
                String authType,
                javax.net.ssl.SSLEngine engine)
                throws java.security.cert.CertificateException {
            throw new java.security.cert.CertificateException(
                    "Client certificate authentication is not supported by PkgWorkerClient");
        }

        @Override
        public void checkServerTrusted(
                java.security.cert.X509Certificate[] chain,
                String authType,
                javax.net.ssl.SSLEngine engine)
                throws java.security.cert.CertificateException {
            validateAndCaptureServerLeaf(chain, authType);
        }

        @Override
        public java.security.cert.X509Certificate[] getAcceptedIssuers() {
            return new java.security.cert.X509Certificate[0];
        }
    }

    private static HttpClient buildHttpClient(
            String baseUrl,
            String tlsMode,
            java.util.concurrent.atomic.AtomicReference<String> observedPeerCertSha256) {
        HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10));
        if (baseUrl.toLowerCase().startsWith("https://") && "pin".equals(tlsMode)) {
            try {
                javax.net.ssl.TrustManager[] trustManagers =
                        new javax.net.ssl.TrustManager[] {
                            new PinnedWorkerTrustManager(observedPeerCertSha256)
                        };
                javax.net.ssl.SSLContext sslContext =
                        javax.net.ssl.SSLContext.getInstance("TLSv1.3");
                sslContext.init(null, trustManagers, new java.security.SecureRandom());
                builder.sslContext(sslContext);
            } catch (Exception e) {
                throw new IllegalStateException("Failed initializing TLS 1.3 client context", e);
            }
        }
        return builder.build();
    }

    public HealthResponse getHealth() {
        if (healthDelegate != null) {
            return healthDelegate.executeIdempotentGet(
                    () ->
                            sendSignedJson(
                                    "GET",
                                    "/v1/health",
                                    null,
                                    HealthResponse.class,
                                    Duration.ofSeconds(10)));
        }
        return sendSignedJson(
                "GET", "/v1/health", null, HealthResponse.class, Duration.ofSeconds(10));
    }

    public HealthResponse getHealthWithBaseUrlForTest(String testBaseUrl) {
        String prev = this.baseUrl;
        this.baseUrl =
                testBaseUrl.endsWith("/")
                        ? testBaseUrl.substring(0, testBaseUrl.length() - 1)
                        : testBaseUrl;
        try {
            return getHealth();
        } finally {
            this.baseUrl = prev;
        }
    }

    public void resetResilienceStateForTest() {
        this.baseUrl = this.defaultBaseUrl;
        if (circuitBreakerMaintenance != null) {
            circuitBreakerMaintenance.resetAll();
        }
    }

    public void setMaxConcurrentCallsForTest(int maxConcurrentCalls) {
        int effectiveMax = Math.max(1, maxConcurrentCalls);
        this.maxConcurrentCalls = effectiveMax;
        this.concurrencySemaphore.set(new Semaphore(effectiveMax, true));
    }

    public int getMaxConcurrentCalls() {
        return this.maxConcurrentCalls;
    }

    public SshFingerprintResponse fetchSshFingerprint(String host, int port) {
        return sendSignedJson(
                "POST",
                "/v1/ssh/fingerprint",
                new SshFingerprintRequest(host, port > 0 ? port : 22, 10),
                SshFingerprintResponse.class,
                Duration.ofSeconds(15));
    }

    public AuthenticatedCallResult<ProbeResponse> probeDevice(
            PhysicalDevice device, Map<String, String> verifyCommands) {
        return executeWithCredentialFallback(
                device,
                target ->
                        sendSignedJson(
                                "POST",
                                "/v1/probe",
                                new ProbeRequest(UUID.randomUUID(), target, verifyCommands),
                                ProbeResponse.class,
                                Duration.ofSeconds(30)));
    }

    public AuthenticatedCallResult<InventoryResponse> collectInventory(
            PhysicalDevice device,
            Map<String, String> envVars,
            Map<String, String> osFacts,
            InventorySpec inventorySpec,
            PrivilegeSpec privilegeSpec,
            Integer dryRunPreviewLimit) {
        int timeoutSec =
                inventorySpec.timeoutSeconds() > 0 ? inventorySpec.timeoutSeconds() + 15 : 75;
        return executeWithCredentialFallback(
                device,
                target ->
                        sendSignedJson(
                                "POST",
                                "/v1/inventory",
                                new InventoryRequest(
                                        UUID.randomUUID(),
                                        target,
                                        envVars,
                                        osFacts,
                                        inventorySpec,
                                        privilegeSpec,
                                        dryRunPreviewLimit),
                                InventoryResponse.class,
                                Duration.ofSeconds(timeoutSec)));
    }

    public AuthenticatedCallResult<UpdateCheckResponse> checkUpdates(
            PhysicalDevice device,
            Map<String, String> envVars,
            boolean skipRefresh,
            UpdateCheckSpec updateCheckSpec,
            PrivilegeSpec privilegeSpec,
            LockSpec lockSpec) {
        // Update check executes both refreshCommand (e.g. apt-get update) and checkCommand (e.g.
        // apt-get -s upgrade),
        // each up to timeoutSeconds plus lock retry backoffs.
        int perCmdSec =
                updateCheckSpec.timeoutSeconds() > 0 ? updateCheckSpec.timeoutSeconds() : 120;
        int timeoutSec = (perCmdSec * 2) + 90;
        return executeWithCredentialFallback(
                device,
                target ->
                        sendSignedJson(
                                "POST",
                                "/v1/updates/check",
                                new UpdateCheckRequest(
                                        UUID.randomUUID(),
                                        target,
                                        envVars,
                                        skipRefresh,
                                        updateCheckSpec,
                                        privilegeSpec,
                                        lockSpec),
                                UpdateCheckResponse.class,
                                Duration.ofSeconds(timeoutSec)));
    }

    public AuthenticatedCallResult<Void> executePatchStreaming(
            UUID executionId,
            PhysicalDevice device,
            Map<String, String> envVars,
            String mode,
            List<String> packages,
            PatchExecSpec patchExecSpec,
            PrivilegeSpec privilegeSpec,
            LockSpec lockSpec,
            Consumer<PatchStreamFrame> frameConsumer) {
        int timeoutSec =
                patchExecSpec.timeoutSeconds() > 0 ? patchExecSpec.timeoutSeconds() + 60 : 1860;
        return executeWithCredentialFallback(
                device,
                target -> {
                    sendSignedNdjsonStream(
                            "/v1/patch/execute",
                            new PatchExecuteRequest(
                                    executionId,
                                    target,
                                    envVars,
                                    mode,
                                    packages,
                                    patchExecSpec,
                                    privilegeSpec,
                                    lockSpec),
                            Duration.ofSeconds(timeoutSec),
                            frameConsumer);
                    return null;
                });
    }

    public CancelResponse cancelExecution(UUID executionId) {
        return sendSignedJson(
                "POST",
                "/v1/executions/" + executionId + "/cancel",
                Map.of(),
                CancelResponse.class,
                Duration.ofSeconds(10));
    }

    public OciWorkerDtos.OciCheckUpdatesResponse checkOciUpdates(
            OciWorkerDtos.OciCheckUpdatesRequest request) {
        return sendSignedJson(
                "POST",
                "/v1/oci/check-updates",
                request,
                OciWorkerDtos.OciCheckUpdatesResponse.class,
                Duration.ofSeconds(30));
    }

    public OciWorkerDtos.WorkerPeerCertDto inspectTlsCertificate(String host, int port) {
        return sendSignedJson(
                "POST",
                "/v1/tls/inspect",
                new OciWorkerDtos.TlsInspectRequest(host, port),
                OciWorkerDtos.WorkerPeerCertDto.class,
                Duration.ofSeconds(15));
    }

    public OciWorkerDtos.PortainerQueryResponse queryPortainer(
            OciWorkerDtos.PortainerQueryRequest request) {
        return sendSignedJson(
                "POST",
                "/v1/portainer/query",
                request,
                OciWorkerDtos.PortainerQueryResponse.class,
                Duration.ofSeconds(25));
    }

    private <T> AuthenticatedCallResult<T> executeWithCredentialFallback(
            PhysicalDevice device, Function<SshTarget, T> action) {
        if (!vaultEngine.isUnsealed()) {
            throw new PkgWorkerException("VAULT_SEALED", "Credential Vault is sealed", 403);
        }

        String hostIp = resolveCurrentIp(device);
        NetworkService sshService =
                CredentialResolver.findSshService(device)
                        .orElseThrow(
                                () ->
                                        new PkgWorkerException(
                                                "SSH_SERVICE_MISSING",
                                                "No SSH service configured on device",
                                                400));

        // TOFU gate (Invariant #8): NEVER decrypt or send credentials if host key is not trusted.
        if (sshService.sshHostKey == null
                || sshService.sshHostKey.isBlank()
                || !Boolean.TRUE.equals(sshService.sshHostKeyTrusted)) {
            throw new PkgWorkerException(
                    "SSH_HOST_KEY_NOT_TRUSTED", "SSH host key is not trusted for this device", 412);
        }

        verifyWorkerIdentityIfRequired();

        List<ResolvedCandidate> candidates = credentialResolver.resolveCandidates(device);
        if (candidates.isEmpty()) {
            throw new PkgWorkerException(
                    "MISSING_CREDENTIAL",
                    "No PKG_MANAGEMENT or SSH credential assigned to device",
                    400);
        }

        Semaphore sem = this.concurrencySemaphore.get();
        if (sem != null) {
            try {
                sem.acquire();
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
                throw new PkgWorkerException(
                        "WORKER_INTERRUPTED",
                        "Interrupted waiting for worker concurrency slot",
                        503);
            }
        }
        try {
            PkgWorkerException lastAuthFailure = null;
            for (int i = 0; i < candidates.size(); i++) {
                ResolvedCandidate candidate = candidates.get(i);
                boolean usedFallback = i > 0 || candidate.fallback();
                try {
                    SshTarget target =
                            buildDecryptedTarget(
                                    hostIp,
                                    sshService.sshHostKey,
                                    candidate.credential(),
                                    candidate.effectivePort());
                    T result = action.apply(target);
                    if (i > 0) {
                        log.warnf(
                                "Primary PKG_MANAGEMENT credential failed for device %s; succeeded using fallback credential %s (%s)",
                                device.id,
                                candidate.credential().id,
                                candidate.credential().username);
                    }
                    return new AuthenticatedCallResult<>(
                            result,
                            candidate.credential().id,
                            candidate.credential().username,
                            usedFallback,
                            candidate.resolutionSource());
                } catch (PkgWorkerException ex) {
                    if ("HOST_KEY_MISMATCH".equals(ex.errorCode())) {
                        if (hostKeyMismatchReporter != null) {
                            hostKeyMismatchReporter.accept(device, ex.actualFingerprint());
                        }
                        // NEVER retry with fallback credential on HOST_KEY_MISMATCH (potential
                        // MITM).
                        throw ex;
                    }
                    if ("AUTH_FAILED".equals(ex.errorCode()) && i + 1 < candidates.size()) {
                        lastAuthFailure = ex;
                        continue;
                    }
                    throw ex;
                }
            }
            throw lastAuthFailure != null
                    ? lastAuthFailure
                    : new PkgWorkerException("AUTH_FAILED", "SSH authentication failed", 502);
        } finally {
            if (sem != null) {
                sem.release();
            }
        }
    }

    private SshTarget buildDecryptedTarget(
            String hostIp, String trustedHostKey, Credential cred, int port) {
        byte[] decryptedBytes = null;
        char[] secretChars = null;
        try {
            decryptedBytes = vaultEngine.decrypt(cred.encryptedPayload, cred.noncePayload);
            CharBuffer cb = StandardCharsets.UTF_8.decode(ByteBuffer.wrap(decryptedBytes));
            secretChars = new char[cb.remaining()];
            cb.get(secretChars);
            if (cb.hasArray()) {
                Arrays.fill(cb.array(), '\0');
            }
            String secretStr = new String(secretChars);
            String sudoSecret = cred.credentialType == CredentialType.PASSWORD ? secretStr : null;
            return new SshTarget(
                    "SSH",
                    hostIp,
                    port,
                    cred.username != null && !cred.username.isBlank() ? cred.username : "root",
                    trustedHostKey,
                    new AuthConfig(cred.credentialType.name(), secretStr, sudoSecret),
                    10);
        } finally {
            if (decryptedBytes != null) {
                Arrays.fill(decryptedBytes, (byte) 0);
            }
            if (secretChars != null) {
                Arrays.fill(secretChars, '\0');
            }
        }
    }

    private static String resolveCurrentIp(PhysicalDevice device) {
        if (device == null || device.identities == null) {
            throw new PkgWorkerException("DEVICE_NO_IP", "Device has no active IP address", 400);
        }
        return device.identities.stream()
                .filter(
                        i ->
                                i != null
                                        && i.current
                                        && i.ipAddress != null
                                        && !i.ipAddress.isBlank())
                .map((NetworkIdentity i) -> i.ipAddress)
                .findFirst()
                .orElseThrow(
                        () ->
                                new PkgWorkerException(
                                        "DEVICE_NO_IP", "Device has no active IP address", 400));
    }

    private void verifyWorkerIdentityIfRequired() {
        ensureTlsSchemeIfRequired();
        if (!requireTls || !"pin".equals(tlsMode)) {
            return;
        }
        certVerifyLock.lock();
        try {
            String challenge = PkgWorkerHmacSigner.generateNonce();
            String ts = String.valueOf(Instant.now().getEpochSecond());
            String nonce = PkgWorkerHmacSigner.generateNonce();
            String sig =
                    PkgWorkerHmacSigner.computeSignature(
                            authSecret, "GET", "/v1/health", ts, nonce, new byte[0]);
            HttpRequest req =
                    HttpRequest.newBuilder()
                            .uri(URI.create(baseUrl + "/v1/health"))
                            .timeout(Duration.ofSeconds(10))
                            .header(PkgWorkerHmacSigner.HEADER_TIMESTAMP, ts)
                            .header(PkgWorkerHmacSigner.HEADER_NONCE, nonce)
                            .header(PkgWorkerHmacSigner.HEADER_SIGNATURE, sig)
                            .header(PkgWorkerHmacSigner.HEADER_CHALLENGE, challenge)
                            .GET()
                            .build();
            HttpResponse<byte[]> resp =
                    httpClient.send(req, HttpResponse.BodyHandlers.ofByteArray());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                throw parseWorkerError(resp.statusCode(), resp.body());
            }
            String peerSha256 = extractLeafSha256(resp);
            String proof =
                    resp.headers().firstValue(PkgWorkerHmacSigner.HEADER_CERT_PROOF).orElse(null);
            if (!PkgWorkerHmacSigner.verifyCertProof(authSecret, peerSha256, challenge, proof)) {
                throw new PkgWorkerException(
                        "WORKER_CERT_PROOF_INVALID",
                        "gnm-pkg-worker TLS certificate proof verification failed",
                        502);
            }
            verifiedPeerCertSha256 = peerSha256;
        } catch (PkgWorkerException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new PkgWorkerException(
                    "WORKER_UNREACHABLE", "Interrupted during worker TLS verification", 500);
        } catch (Exception e) {
            throw new PkgWorkerException(
                    "WORKER_UNREACHABLE", "Worker TLS verification failed: " + e.getMessage(), 502);
        } finally {
            certVerifyLock.unlock();
        }
    }

    private String extractLeafSha256(HttpResponse<?> resp) throws Exception {
        var sessionOpt = resp.sslSession();
        if (sessionOpt.isPresent()) {
            java.security.cert.Certificate[] certs = sessionOpt.get().getPeerCertificates();
            if (certs != null && certs.length > 0) {
                byte[] digest =
                        java.security.MessageDigest.getInstance("SHA-256")
                                .digest(certs[0].getEncoded());
                return java.util.HexFormat.of().formatHex(digest);
            }
        }
        String fallback = observedPeerCertSha256.get();
        if (fallback != null && !fallback.isBlank()) {
            return fallback;
        }
        throw new PkgWorkerException(
                "WORKER_CERT_PROOF_INVALID",
                "Missing peer TLS certificate during worker verification",
                502);
    }

    private void ensureTlsSchemeIfRequired() {
        if (requireTls && !baseUrl.toLowerCase().startsWith("https://")) {
            throw new PkgWorkerException(
                    "WORKER_TLS_REQUIRED",
                    "TLS (https://) is required for gnm-pkg-worker communication",
                    502);
        }
    }

    private <T> T sendSignedJson(
            String method, String path, Object payload, Class<T> responseType, Duration timeout) {
        ensureTlsSchemeIfRequired();
        long startNanos = System.nanoTime();
        String outcome = "error";
        byte[] bodyBytes = null;
        try {
            bodyBytes = payload == null ? new byte[0] : objectMapper.writeValueAsBytes(payload);
            String ts = String.valueOf(Instant.now().getEpochSecond());
            String nonce = PkgWorkerHmacSigner.generateNonce();
            String sig =
                    PkgWorkerHmacSigner.computeSignature(
                            authSecret, method, path, ts, nonce, bodyBytes);

            HttpRequest.Builder reqBuilder =
                    HttpRequest.newBuilder()
                            .uri(URI.create(baseUrl + path))
                            .timeout(timeout)
                            .header(PkgWorkerHmacSigner.HEADER_TIMESTAMP, ts)
                            .header(PkgWorkerHmacSigner.HEADER_NONCE, nonce)
                            .header(PkgWorkerHmacSigner.HEADER_SIGNATURE, sig);

            if ("GET".equalsIgnoreCase(method)) {
                reqBuilder.GET();
            } else {
                reqBuilder
                        .header("Content-Type", "application/json")
                        .method(method, HttpRequest.BodyPublishers.ofByteArray(bodyBytes));
            }

            HttpResponse<byte[]> resp =
                    httpClient.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofByteArray());
            if (requireTls && "pin".equals(tlsMode) && verifiedPeerCertSha256 != null) {
                String currentLeaf = extractLeafSha256(resp);
                if (!verifiedPeerCertSha256.equals(currentLeaf)) {
                    throw new PkgWorkerException(
                            "WORKER_CERT_PROOF_INVALID",
                            "gnm-pkg-worker TLS certificate changed unexpectedly",
                            502);
                }
            }
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                outcome = "success";
                return objectMapper.readValue(resp.body(), responseType);
            }
            throw parseWorkerError(resp.statusCode(), resp.body());
        } catch (PkgWorkerException e) {
            outcome = e.errorCode() != null ? e.errorCode() : "worker_error";
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            outcome = "interrupted";
            throw new PkgWorkerException(
                    "WORKER_UNREACHABLE",
                    "Interrupted while communicating with gnm-pkg-worker: " + e.getMessage(),
                    500);
        } catch (Exception e) {
            outcome = "unreachable";
            throw new PkgWorkerException(
                    "WORKER_UNREACHABLE",
                    "Failed to communicate with gnm-pkg-worker: " + e.getMessage(),
                    502);
        } finally {
            recordWorkerMetric(path, outcome, startNanos);
            if (bodyBytes != null) {
                Arrays.fill(bodyBytes, (byte) 0);
            }
        }
    }

    private void recordWorkerMetric(String path, String outcome, long startNanos) {
        if (metricsInstance != null && metricsInstance.isResolvable()) {
            metricsInstance
                    .get()
                    .recordWorkerCall(
                            path, outcome, Duration.ofNanos(System.nanoTime() - startNanos));
        }
    }

    private void sendSignedNdjsonStream(
            String path,
            Object payload,
            Duration timeout,
            Consumer<PatchStreamFrame> frameConsumer) {
        ensureTlsSchemeIfRequired();
        byte[] bodyBytes = null;
        try {
            bodyBytes = objectMapper.writeValueAsBytes(payload);
            String ts = String.valueOf(Instant.now().getEpochSecond());
            String nonce = PkgWorkerHmacSigner.generateNonce();
            String sig =
                    PkgWorkerHmacSigner.computeSignature(
                            authSecret, "POST", path, ts, nonce, bodyBytes);

            HttpRequest req =
                    HttpRequest.newBuilder()
                            .uri(URI.create(baseUrl + path))
                            .timeout(timeout)
                            .header("Content-Type", "application/json")
                            .header(PkgWorkerHmacSigner.HEADER_TIMESTAMP, ts)
                            .header(PkgWorkerHmacSigner.HEADER_NONCE, nonce)
                            .header(PkgWorkerHmacSigner.HEADER_SIGNATURE, sig)
                            .POST(HttpRequest.BodyPublishers.ofByteArray(bodyBytes))
                            .build();

            HttpResponse<InputStream> resp =
                    httpClient.send(req, HttpResponse.BodyHandlers.ofInputStream());
            if (requireTls && "pin".equals(tlsMode) && verifiedPeerCertSha256 != null) {
                String currentLeaf = extractLeafSha256(resp);
                if (!verifiedPeerCertSha256.equals(currentLeaf)) {
                    if (resp.body() != null) {
                        resp.body().close();
                    }
                    throw new PkgWorkerException(
                            "WORKER_CERT_PROOF_INVALID",
                            "gnm-pkg-worker TLS certificate changed unexpectedly",
                            502);
                }
            }
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                try (InputStream errStream = resp.body()) {
                    throw parseWorkerError(resp.statusCode(), errStream.readAllBytes());
                }
            }

            try (BufferedReader reader =
                    new BufferedReader(
                            new InputStreamReader(resp.body(), StandardCharsets.UTF_8))) {
                String line;
                while ((line = reader.readLine()) != null) {
                    String trimmed = line.trim();
                    if (trimmed.isEmpty()) {
                        continue;
                    }
                    PatchStreamFrame frame =
                            objectMapper.readValue(trimmed, PatchStreamFrame.class);
                    frameConsumer.accept(frame);
                }
            }
        } catch (PkgWorkerException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new PkgWorkerException(
                    "WORKER_UNREACHABLE",
                    "Interrupted while communicating with gnm-pkg-worker: " + e.getMessage(),
                    500);
        } catch (Exception e) {
            throw new PkgWorkerException(
                    "WORKER_STREAM_FAILED",
                    "Streaming execution from gnm-pkg-worker failed: " + e.getMessage(),
                    502);
        } finally {
            if (bodyBytes != null) {
                Arrays.fill(bodyBytes, (byte) 0);
            }
        }
    }

    private PkgWorkerException parseWorkerError(int status, byte[] body) {
        try {
            if (body != null && body.length > 0) {
                ApiError err = objectMapper.readValue(body, ApiError.class);
                if (err != null && err.errorCode() != null) {
                    return new PkgWorkerException(
                            err.errorCode(),
                            err.message() != null ? err.message() : "Worker error",
                            status,
                            err.actualFingerprint(),
                            err.exitCode());
                }
            }
        } catch (Exception ignored) {
            // Fall through to generic worker error.
        }
        return new PkgWorkerException(
                "INTERNAL_ERROR", "gnm-pkg-worker returned HTTP " + status, status);
    }

    private static void recordHostKeyMismatchThreat(
            PhysicalDevice device, String actualFp, Event<ThreatEvent> threatBroadcaster) {
        if (device == null || device.id == null) {
            return;
        }
        try {
            String ip =
                    device.identities == null
                            ? "unknown"
                            : device.identities.stream()
                                    .filter(i -> i != null && i.current)
                                    .map(i -> i.ipAddress)
                                    .findFirst()
                                    .orElse("unknown");
            String desc =
                    "SSH Host Key mutation detected! Remote host identification has changed. Key: "
                            + (actualFp != null ? actualFp : "unknown");
            QuarkusTransaction.requiringNew()
                    .run(
                            () -> {
                                ThreatEvent existing =
                                        ThreatEvent.find(
                                                        "physicalDeviceId = ?1 and description = ?2 and resolved = false",
                                                        device.id,
                                                        desc)
                                                .firstResult();
                                if (existing != null) {
                                    existing.detectedAt = Instant.now();
                                    existing.persist();
                                    if (threatBroadcaster != null) {
                                        threatBroadcaster.fireAsync(existing);
                                    }
                                } else {
                                    ThreatEvent threat = new ThreatEvent();
                                    threat.severity = "HIGH";
                                    threat.description = desc;
                                    threat.physicalDeviceId = device.id;
                                    threat.ipAddress = ip;
                                    threat.detectedAt = Instant.now();
                                    threat.persist();
                                    if (threatBroadcaster != null) {
                                        threatBroadcaster.fireAsync(threat);
                                    }
                                }
                            });
        } catch (Exception e) {
            log.error("Failed to record SSH host key mismatch threat event", e);
        }
    }
}
