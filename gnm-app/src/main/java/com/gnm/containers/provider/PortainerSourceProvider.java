package com.gnm.containers.provider;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.containers.model.ContainerEnvironment;
import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.ContainerSourceType;
import com.gnm.containers.tls.TlsTrustService;
import com.gnm.containers.tls.UntrustedTlsCertificateException;
import com.gnm.pkgmgmt.client.PkgWorkerClient;
import com.gnm.pkgmgmt.client.dto.OciWorkerDtos;
import com.gnm.service.VaultEngine;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.inject.Instance;
import jakarta.inject.Inject;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Optional;
import javax.net.ssl.SSLContext;

/**
 * Portainer REST API provider supporting Docker and Swarm environments.
 *
 * <p>All HTTPS requests use {@link TlsTrustService#buildSslContext(String, int)} so untrusted
 * self-signed certificates fail closed before the {@code X-API-Key} header is ever transmitted.
 */
@ApplicationScoped
public class PortainerSourceProvider implements ContainerSourceProvider {

    private static final Duration CONNECT_TIMEOUT = Duration.ofSeconds(10);
    private static final Duration REQUEST_TIMEOUT = Duration.ofSeconds(20);

    private final TlsTrustService tlsTrustService;
    private final VaultEngine vaultEngine;
    private final ObjectMapper objectMapper;

    @Inject Instance<PkgWorkerClient> pkgWorkerClientInstance;

    @Inject
    public PortainerSourceProvider(
            TlsTrustService tlsTrustService, VaultEngine vaultEngine, ObjectMapper objectMapper) {
        this.tlsTrustService = tlsTrustService;
        this.vaultEngine = vaultEngine;
        this.objectMapper = objectMapper;
    }

    @Override
    public ContainerSourceType supportedType() {
        return ContainerSourceType.PORTAINER;
    }

    @Override
    public ConnectionTestResult testConnection(ContainerSource source) {
        try {
            List<DiscoveredEnvironment> envs = discoverEnvironments(source);
            return ConnectionTestResult.success(envs.size());
        } catch (Exception e) {
            Optional<UntrustedTlsCertificateException> untrusted =
                    TlsTrustService.findUntrustedCertCause(e);
            if (untrusted.isPresent()) {
                return ConnectionTestResult.untrusted(untrusted.get().getPeerCertificate());
            }
            return ConnectionTestResult.error(
                    e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName());
        }
    }

    @Override
    public List<DiscoveredEnvironment> discoverEnvironments(ContainerSource source) {
        String body = executeGet(source, "/api/endpoints");
        try {
            JsonNode root = objectMapper.readTree(body);
            if (!root.isArray()) {
                return List.of();
            }
            List<DiscoveredEnvironment> result = new ArrayList<>();
            for (JsonNode node : root) {
                String id = node.path("Id").asText("");
                if (id.isBlank()) {
                    continue;
                }
                String name = node.path("Name").asText("Environment " + id);
                int typeCode = node.path("Type").asInt(1);
                String envType = mapPortainerEnvironmentType(typeCode);
                String url = node.path("URL").asText(null);
                result.add(new DiscoveredEnvironment(id, name, envType, url));
            }
            return result;
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to parse Portainer environments response: " + e.getMessage(), e);
        }
    }

    @Override
    public List<DiscoveredWorkload> discoverWorkloads(
            ContainerSource source, ContainerEnvironment environment) {
        if ("KUBERNETES".equalsIgnoreCase(environment.environmentType)) {
            // Kubernetes discovery is planned for Phase 2
            return List.of();
        }
        String path =
                "/api/endpoints/"
                        + environment.externalId
                        + "/docker/containers/json?all="
                        + source.includeStopped;
        String body = executeGet(source, path);
        return parseDockerContainersJson(body);
    }

    List<DiscoveredWorkload> parseDockerContainersJson(String body) {
        try {
            JsonNode root = objectMapper.readTree(body);
            if (!root.isArray()) {
                return List.of();
            }
            List<DiscoveredWorkload> workloads = new ArrayList<>();
            for (JsonNode node : root) {
                String id = node.path("Id").asText("");
                if (id.isBlank()) {
                    continue;
                }
                String name = extractContainerName(node, id);
                String imageRef = node.path("Image").asText("");
                if (imageRef.isBlank()) {
                    continue;
                }
                ImageReferenceParser.ParsedImage parsed = ImageReferenceParser.parse(imageRef);
                String imageId = node.path("ImageID").asText(null);
                String state = node.path("State").asText("unknown");

                JsonNode labels = node.path("Labels");
                String namespace =
                        firstNonBlank(
                                labels, "com.docker.compose.project", "com.docker.stack.namespace");
                String ociSource =
                        firstNonBlank(
                                labels,
                                "org.opencontainers.image.source",
                                "org.label-schema.vcs-url",
                                "org.opencontainers.image.url");
                String currentVersion =
                        firstNonBlank(
                                labels,
                                "org.opencontainers.image.version",
                                "org.label-schema.version");

                String digest = parsed.digest() != null ? parsed.digest() : imageId;

                workloads.add(
                        new DiscoveredWorkload(
                                id,
                                name,
                                namespace,
                                "CONTAINER",
                                imageRef,
                                parsed.repository(),
                                parsed.tag(),
                                digest,
                                currentVersion,
                                ociSource,
                                state));
            }
            return workloads;
        } catch (Exception e) {
            throw new IllegalStateException(
                    "Failed to parse Portainer containers response: " + e.getMessage(), e);
        }
    }

    protected String executeGet(ContainerSource source, String path) {
        String baseUrl = normalizeBaseUrl(source.baseUrl);
        URI targetUri = URI.create(baseUrl + path);

        HttpClient.Builder clientBuilder = HttpClient.newBuilder().connectTimeout(CONNECT_TIMEOUT);
        if ("https".equalsIgnoreCase(targetUri.getScheme())) {
            TlsTrustService.HostPort hp = TlsTrustService.parseHostPort(baseUrl, null);
            SSLContext sslContext = tlsTrustService.buildSslContext(hp.host(), hp.port());
            clientBuilder.sslContext(sslContext);
        }
        HttpClient client = clientBuilder.build();

        byte[] apiKeyBytes = null;
        try {
            HttpRequest.Builder reqBuilder =
                    HttpRequest.newBuilder()
                            .uri(targetUri)
                            .timeout(REQUEST_TIMEOUT)
                            .header("Accept", "application/json")
                            .GET();

            if (source.encryptedSecret != null
                    && source.encryptedSecret.length > 0
                    && source.secretNonce != null
                    && source.secretNonce.length > 0) {
                apiKeyBytes = vaultEngine.decrypt(source.encryptedSecret, source.secretNonce);
                reqBuilder.header("X-API-Key", new String(apiKeyBytes, StandardCharsets.UTF_8));
            }

            HttpResponse<String> response =
                    client.send(reqBuilder.build(), HttpResponse.BodyHandlers.ofString());
            if (response.statusCode() < 200 || response.statusCode() >= 300) {
                throw new IllegalStateException(
                        "Portainer returned HTTP " + response.statusCode() + " for " + path);
            }
            return response.body();
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new IllegalStateException("Portainer request interrupted for " + path, e);
        } catch (RuntimeException e) {
            throw e;
        } catch (Exception e) {
            if (TlsTrustService.isJavaCertParseFailure(e)) {
                return executeGetViaPkgWorker(baseUrl, targetUri, path, apiKeyBytes);
            }
            throw new IllegalStateException(
                    "Portainer request failed for " + path + ": " + e.getMessage(), e);
        } finally {
            if (apiKeyBytes != null) {
                Arrays.fill(apiKeyBytes, (byte) 0);
            }
        }
    }

    private String executeGetViaPkgWorker(
            String baseUrl, URI targetUri, String path, byte[] apiKeyBytes) {
        if (pkgWorkerClientInstance == null || !pkgWorkerClientInstance.isResolvable()) {
            throw new IllegalStateException(
                    "Portainer TLS certificate cannot be parsed by Java 21 and gnm-pkg-worker is"
                            + " unavailable");
        }
        TlsTrustService.HostPort hp = TlsTrustService.parseHostPort(baseUrl, null);
        List<String> trustedPems = tlsTrustService.getTrustedPemsForHost(hp.host(), hp.port());
        String apiKey =
                apiKeyBytes != null && apiKeyBytes.length > 0
                        ? new String(apiKeyBytes, StandardCharsets.UTF_8)
                        : null;

        String operation = "ENDPOINTS";
        String endpointId = null;
        boolean includeStopped = false;
        if (path.contains("/docker/containers/json")) {
            operation = "CONTAINERS";
            String prefix = "/api/endpoints/";
            int start = path.indexOf(prefix);
            int end = path.indexOf("/docker/containers/json");
            if (start >= 0 && end > start + prefix.length()) {
                endpointId = path.substring(start + prefix.length(), end);
            }
            includeStopped = path.contains("all=true");
        }

        OciWorkerDtos.PortainerQueryResponse resp =
                pkgWorkerClientInstance
                        .get()
                        .queryPortainer(
                                new OciWorkerDtos.PortainerQueryRequest(
                                        targetUri.getScheme(),
                                        hp.host(),
                                        hp.port(),
                                        operation,
                                        endpointId,
                                        includeStopped,
                                        apiKey,
                                        trustedPems));
        if (resp.untrustedCertificate() != null) {
            TlsTrustService.PeerCertificateInfo info =
                    tlsTrustService.fromWorkerPeerCert(resp.untrustedCertificate());
            throw new IllegalStateException(
                    "Untrusted TLS certificate",
                    new UntrustedTlsCertificateException(
                            "Untrusted TLS certificate for "
                                    + info.host()
                                    + ":"
                                    + info.port()
                                    + " (SHA-256: "
                                    + info.sha256Fingerprint()
                                    + "). An administrator must explicitly trust this certificate.",
                            info,
                            null));
        }
        if (resp.error() != null && !resp.error().isBlank()) {
            throw new IllegalStateException(
                    "Portainer request failed via worker for " + path + ": " + resp.error());
        }
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IllegalStateException(
                    "Portainer returned HTTP " + resp.statusCode() + " for " + path);
        }
        return resp.body();
    }

    private static String normalizeBaseUrl(String baseUrl) {
        if (baseUrl == null || baseUrl.isBlank()) {
            throw new IllegalArgumentException("Source baseUrl is required");
        }
        String trimmed = baseUrl.trim();
        while (trimmed.endsWith("/")) {
            trimmed = trimmed.substring(0, trimmed.length() - 1);
        }
        return trimmed;
    }

    private static String mapPortainerEnvironmentType(int typeCode) {
        return switch (typeCode) {
            case 1, 2 -> "DOCKER";
            case 3, 4 -> "SWARM";
            case 5, 6, 7 -> "KUBERNETES";
            default -> "DOCKER";
        };
    }

    private static String extractContainerName(JsonNode node, String fallbackId) {
        JsonNode names = node.path("Names");
        if (names.isArray() && !names.isEmpty()) {
            String raw = names.get(0).asText("");
            if (raw.startsWith("/")) {
                raw = raw.substring(1);
            }
            if (!raw.isBlank()) {
                return raw;
            }
        }
        return fallbackId.length() > 12 ? fallbackId.substring(0, 12) : fallbackId;
    }

    private static String firstNonBlank(JsonNode labels, String... keys) {
        if (labels == null || !labels.isObject()) {
            return null;
        }
        for (String key : keys) {
            JsonNode v = labels.get(key);
            if (v != null && v.isTextual() && !v.asText().isBlank()) {
                return v.asText().trim();
            }
        }
        return null;
    }
}
