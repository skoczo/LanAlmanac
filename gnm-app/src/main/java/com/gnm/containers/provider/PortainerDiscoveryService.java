package com.gnm.containers.provider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.TlsVerificationStatus;
import com.gnm.containers.tls.TlsTrustService;
import com.gnm.containers.tls.UntrustedTlsCertificateException;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.dto.OciWorkerDtos;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import javax.net.ssl.SSLContext;

/**
 * Auto-detects Portainer instances on already-discovered network devices (default ports 9443 HTTPS
 * and 9000 HTTP) using fail-closed TLS verification. Never sends credentials during detection.
 */
@ApplicationScoped
public class PortainerDiscoveryService {

    private static final Duration PROBE_TIMEOUT = Duration.ofSeconds(3);
    private static final Set<Integer> PORTAINER_PORTS = Set.of(9443, 9000);

    private final TlsTrustService tlsTrustService;
    private final ObjectMapper objectMapper;

    @Inject Instance<PkgWorkerClient> pkgWorkerClientInstance;

    @Inject
    public PortainerDiscoveryService(TlsTrustService tlsTrustService, ObjectMapper objectMapper) {
        this.tlsTrustService = tlsTrustService;
        this.objectMapper = objectMapper;
    }

    public record DiscoveredPortainerCandidate(
            UUID physicalDeviceId,
            String deviceName,
            String ipAddress,
            int port,
            String suggestedUrl,
            String portainerVersion,
            boolean confirmedPortainer,
            TlsVerificationStatus tlsStatus,
            TlsTrustService.PeerCertificateInfo untrustedCertificate,
            boolean alreadyConfigured) {}

    public List<DiscoveredPortainerCandidate> discoverCandidates() {
        List<NetworkService> candidateServices = NetworkService.list("port in ?1", PORTAINER_PORTS);
        if (candidateServices.isEmpty()) {
            return List.of();
        }

        Set<String> configuredUrls = new HashSet<>();
        for (ContainerSource src : ContainerSource.<ContainerSource>listAll()) {
            if (src.baseUrl != null) {
                configuredUrls.add(normalizeUrl(src.baseUrl));
            }
        }

        record ProbeTarget(
                UUID deviceId,
                String deviceName,
                String ip,
                int port,
                String url,
                boolean configured) {}

        List<ProbeTarget> targets = new ArrayList<>();
        Set<String> seenKeys = new HashSet<>();
        for (NetworkService svc : candidateServices) {
            if (svc.physicalDevice == null || svc.port == null) {
                continue;
            }
            PhysicalDevice dev = svc.physicalDevice;
            String ip = resolvePrimaryIp(dev);
            if (ip == null || ip.isBlank()) {
                continue;
            }
            String key = ip + ":" + svc.port;
            if (!seenKeys.add(key)) {
                continue;
            }
            String scheme = svc.port == 9443 ? "https" : "http";
            String url = scheme + "://" + ip + ":" + svc.port;
            boolean alreadyConfigured = configuredUrls.contains(normalizeUrl(url));
            String devName =
                    dev.displayName != null && !dev.displayName.isBlank() ? dev.displayName : ip;
            targets.add(new ProbeTarget(dev.id, devName, ip, svc.port, url, alreadyConfigured));
        }

        List<DiscoveredPortainerCandidate> results = new ArrayList<>();
        try (var executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<Future<Optional<DiscoveredPortainerCandidate>>> futures =
                    targets.stream()
                            .map(
                                    t ->
                                            executor.submit(
                                                    () ->
                                                            probeTarget(
                                                                    t.deviceId(),
                                                                    t.deviceName(),
                                                                    t.ip(),
                                                                    t.port(),
                                                                    t.url(),
                                                                    t.configured())))
                            .toList();
            for (var future : futures) {
                try {
                    future.get().ifPresent(results::add);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    break;
                } catch (Exception ignored) {
                    // Individual probe failure must not block remaining candidates
                }
            }
        }

        results.sort(
                Comparator.comparing(DiscoveredPortainerCandidate::alreadyConfigured)
                        .thenComparing(DiscoveredPortainerCandidate::deviceName));
        return results;
    }

    public Optional<DiscoveredPortainerCandidate> probeTarget(
            UUID deviceId,
            String deviceName,
            String ip,
            int port,
            String baseUrl,
            boolean alreadyConfigured) {
        boolean isHttps = baseUrl.startsWith("https://");
        try {
            HttpClient.Builder builder = HttpClient.newBuilder().connectTimeout(PROBE_TIMEOUT);
            if (isHttps) {
                SSLContext sslContext = tlsTrustService.buildSslContext(ip, port);
                builder.sslContext(sslContext);
            }
            HttpClient client = builder.build();
            HttpRequest req =
                    HttpRequest.newBuilder()
                            .uri(URI.create(baseUrl + "/api/status"))
                            .timeout(PROBE_TIMEOUT)
                            .header("Accept", "application/json")
                            .GET()
                            .build();
            HttpResponse<String> resp = client.send(req, HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                String version = parsePortainerVersion(resp.body());
                if (version != null) {
                    return Optional.of(
                            new DiscoveredPortainerCandidate(
                                    deviceId,
                                    deviceName,
                                    ip,
                                    port,
                                    baseUrl,
                                    version,
                                    true,
                                    isHttps
                                            ? TlsVerificationStatus.TRUSTED
                                            : TlsVerificationStatus.UNKNOWN,
                                    null,
                                    alreadyConfigured));
                }
            }
            return Optional.empty();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return Optional.empty();
        } catch (Exception e) {
            Optional<UntrustedTlsCertificateException> untrusted =
                    TlsTrustService.findUntrustedCertCause(e);
            if (untrusted.isPresent()) {
                return Optional.of(
                        new DiscoveredPortainerCandidate(
                                deviceId,
                                deviceName,
                                ip,
                                port,
                                baseUrl,
                                null,
                                false,
                                TlsVerificationStatus.UNTRUSTED_CERT,
                                untrusted.get().getPeerCertificate(),
                                alreadyConfigured));
            }
            if (isHttps && TlsTrustService.isJavaCertParseFailure(e)) {
                return probeViaPkgWorker(
                        deviceId, deviceName, ip, port, baseUrl, alreadyConfigured);
            }
            return Optional.empty();
        }
    }

    private Optional<DiscoveredPortainerCandidate> probeViaPkgWorker(
            UUID deviceId,
            String deviceName,
            String ip,
            int port,
            String baseUrl,
            boolean alreadyConfigured) {
        if (pkgWorkerClientInstance == null || !pkgWorkerClientInstance.isResolvable()) {
            return Optional.empty();
        }
        try {
            List<String> trustedPems = tlsTrustService.getTrustedPemsForHost(ip, port);
            OciWorkerDtos.PortainerQueryResponse resp =
                    pkgWorkerClientInstance
                            .get()
                            .queryPortainer(
                                    new OciWorkerDtos.PortainerQueryRequest(
                                            "https",
                                            ip,
                                            port,
                                            "STATUS",
                                            null,
                                            false,
                                            null,
                                            trustedPems));
            if (resp.untrustedCertificate() != null) {
                return Optional.of(
                        new DiscoveredPortainerCandidate(
                                deviceId,
                                deviceName,
                                ip,
                                port,
                                baseUrl,
                                null,
                                false,
                                TlsVerificationStatus.UNTRUSTED_CERT,
                                tlsTrustService.fromWorkerPeerCert(resp.untrustedCertificate()),
                                alreadyConfigured));
            }
            if (resp.statusCode() >= 200 && resp.statusCode() < 300) {
                String version = parsePortainerVersion(resp.body());
                if (version != null) {
                    return Optional.of(
                            new DiscoveredPortainerCandidate(
                                    deviceId,
                                    deviceName,
                                    ip,
                                    port,
                                    baseUrl,
                                    version,
                                    true,
                                    TlsVerificationStatus.TRUSTED,
                                    null,
                                    alreadyConfigured));
                }
            }
            return Optional.empty();
        } catch (Exception ignored) {
            return Optional.empty();
        }
    }

    String parsePortainerVersion(String body) {
        if (body == null || body.isBlank()) {
            return null;
        }
        try {
            JsonNode root = objectMapper.readTree(body);
            String version = root.path("Version").asText("");
            String instanceId = root.path("InstanceID").asText("");
            if (!version.isBlank() && !instanceId.isBlank()) {
                return version;
            }
            return null;
        } catch (Exception e) {
            return null;
        }
    }

    private static String resolvePrimaryIp(PhysicalDevice device) {
        if (device.identities == null || device.identities.isEmpty()) {
            return null;
        }
        return device.identities.stream()
                .filter(id -> id.ipAddress != null && !id.ipAddress.isBlank())
                .sorted(
                        Comparator.comparing(
                                (NetworkIdentity id) -> id.lastSeen,
                                Comparator.nullsLast(Comparator.reverseOrder())))
                .map(id -> id.ipAddress)
                .findFirst()
                .orElse(null);
    }

    private static String normalizeUrl(String url) {
        String trimmed = url.trim().toLowerCase();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }
}
