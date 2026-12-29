package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.containers.model.ContainerEnvironment;
import com.gnm.containers.model.ContainerSource;
import com.gnm.containers.model.ContainerSourceType;
import com.gnm.containers.model.TlsVerificationStatus;
import com.gnm.containers.model.TrustedTlsCertificate;
import com.gnm.containers.provider.ContainerSourceProvider;
import com.gnm.containers.provider.PortainerDiscoveryService;
import com.gnm.containers.provider.PortainerSourceProvider;
import com.gnm.containers.service.ContainerUpdateOrchestrator;
import com.gnm.containers.tls.TlsTrustService;
import com.gnm.model.PhysicalDevice;
import com.gnm.pkgmgmt.schedule.CronScheduleCalculator;
import com.gnm.service.VaultEngine;
import io.quarkus.security.identity.SecurityIdentity;
import io.smallrye.common.annotation.RunOnVirtualThread;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Path("/api/containers/sources")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed({"gnm-admin", "gnm-operator", "gnm-viewer"})
public class ContainerSourceResource {

    private final VaultEngine vaultEngine;
    private final TlsTrustService tlsTrustService;
    private final PortainerSourceProvider portainerProvider;
    private final PortainerDiscoveryService portainerDiscoveryService;
    private final ContainerUpdateOrchestrator orchestrator;
    private final CronScheduleCalculator cronScheduleCalculator;
    private final AuditService auditService;
    private final SecurityIdentity securityIdentity;

    @Context HttpServerRequest httpRequest;

    @Inject
    public ContainerSourceResource(
            VaultEngine vaultEngine,
            TlsTrustService tlsTrustService,
            PortainerSourceProvider portainerProvider,
            PortainerDiscoveryService portainerDiscoveryService,
            ContainerUpdateOrchestrator orchestrator,
            CronScheduleCalculator cronScheduleCalculator,
            AuditService auditService,
            SecurityIdentity securityIdentity) {
        this.vaultEngine = vaultEngine;
        this.tlsTrustService = tlsTrustService;
        this.portainerProvider = portainerProvider;
        this.portainerDiscoveryService = portainerDiscoveryService;
        this.orchestrator = orchestrator;
        this.cronScheduleCalculator = cronScheduleCalculator;
        this.auditService = auditService;
        this.securityIdentity = securityIdentity;
    }

    public record ContainerEnvironmentDto(
            UUID id,
            String externalId,
            String name,
            String environmentType,
            String endpointUrl,
            UUID physicalDeviceId,
            String physicalDeviceName,
            Instant lastSeenAt) {
        public static ContainerEnvironmentDto from(ContainerEnvironment env) {
            return new ContainerEnvironmentDto(
                    env.id,
                    env.externalId,
                    env.name,
                    env.environmentType,
                    env.endpointUrl,
                    env.physicalDevice != null ? env.physicalDevice.id : null,
                    env.physicalDevice != null ? env.physicalDevice.displayName : null,
                    env.lastSeenAt);
        }
    }

    public record UntrustedCertSummaryDto(
            String sha256Fingerprint,
            String subjectDn,
            String issuerDn,
            String sans,
            Instant notBefore,
            Instant notAfter) {}

    public record ContainerSourceDto(
            UUID id,
            String name,
            ContainerSourceType sourceType,
            String baseUrl,
            boolean hasSecret,
            boolean includeStopped,
            String cronSchedule,
            Instant nextRunAt,
            boolean enabled,
            TlsVerificationStatus tlsStatus,
            UntrustedCertSummaryDto untrustedCertificate,
            String lastError,
            Instant lastCheckedAt,
            Instant createdAt,
            Instant updatedAt,
            List<ContainerEnvironmentDto> environments) {
        public static ContainerSourceDto from(ContainerSource s, List<ContainerEnvironment> envs) {
            UntrustedCertSummaryDto certSummary =
                    s.tlsStatus == TlsVerificationStatus.UNTRUSTED_CERT
                                    && s.untrustedCertFingerprint != null
                            ? new UntrustedCertSummaryDto(
                                    s.untrustedCertFingerprint,
                                    s.untrustedCertSubject,
                                    s.untrustedCertIssuer,
                                    s.untrustedCertSans,
                                    s.untrustedCertNotBefore,
                                    s.untrustedCertNotAfter)
                            : null;
            return new ContainerSourceDto(
                    s.id,
                    s.name,
                    s.sourceType,
                    s.baseUrl,
                    s.encryptedSecret != null && s.encryptedSecret.length > 0,
                    s.includeStopped,
                    s.cronSchedule,
                    s.nextRunAt,
                    s.enabled,
                    s.tlsStatus,
                    certSummary,
                    s.lastError,
                    s.lastCheckedAt,
                    s.createdAt,
                    s.updatedAt,
                    envs.stream().map(ContainerEnvironmentDto::from).toList());
        }
    }

    public record CreateOrUpdateSourceRequest(
            String name,
            ContainerSourceType sourceType,
            String baseUrl,
            String apiKey,
            Boolean includeStopped,
            String cronSchedule,
            Boolean enabled) {}

    public record TrustSourceTlsRequest(String expectedSha256Fingerprint) {}

    public record LinkDeviceRequest(UUID physicalDeviceId) {}

    @GET
    public List<ContainerSourceDto> list() {
        List<ContainerSource> sources = ContainerSource.list("order by name asc");
        return sources.stream()
                .map(
                        s -> {
                            List<ContainerEnvironment> envs =
                                    ContainerEnvironment.list(
                                            "source.id = ?1 order by name asc", s.id);
                            return ContainerSourceDto.from(s, envs);
                        })
                .toList();
    }

    @GET
    @Path("/discovered")
    @RunOnVirtualThread
    public List<PortainerDiscoveryService.DiscoveredPortainerCandidate> discoverPortainerNodes() {
        return portainerDiscoveryService.discoverCandidates();
    }

    @POST
    @RolesAllowed("gnm-admin")
    @Transactional
    public Response create(CreateOrUpdateSourceRequest req) {
        if (req == null
                || req.name() == null
                || req.name().isBlank()
                || req.baseUrl() == null
                || req.baseUrl().isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "name and baseUrl are required"))
                    .build();
        }
        ContainerSource source = new ContainerSource();
        source.name = req.name().trim();
        source.sourceType =
                req.sourceType() != null ? req.sourceType() : ContainerSourceType.PORTAINER;
        source.baseUrl = req.baseUrl().trim();
        source.includeStopped = Boolean.TRUE.equals(req.includeStopped());
        source.cronSchedule =
                req.cronSchedule() != null && !req.cronSchedule().isBlank()
                        ? req.cronSchedule().trim()
                        : "0 */6 * * *";
        source.enabled = req.enabled() == null || req.enabled();
        source.nextRunAt =
                cronScheduleCalculator.nextExecution(source.cronSchedule, "UTC", Instant.now());
        source.createdAt = Instant.now();
        source.updatedAt = Instant.now();

        if (req.apiKey() != null && !req.apiKey().isBlank()) {
            encryptSecretIntoSource(source, req.apiKey());
        }
        source.persist();
        auditService.recordSuccess(
                "CONTAINER_SOURCE_CREATED",
                "CONTAINER_SOURCE",
                source.id.toString(),
                Map.of("name", source.name, "sourceType", source.sourceType.name()),
                httpRequest);
        return Response.status(Response.Status.CREATED)
                .entity(ContainerSourceDto.from(source, List.of()))
                .build();
    }

    @PUT
    @Path("/{id}")
    @RolesAllowed("gnm-admin")
    @Transactional
    public Response update(@PathParam("id") UUID id, CreateOrUpdateSourceRequest req) {
        ContainerSource source = ContainerSource.findById(id);
        if (source == null) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Container source not found"))
                    .build();
        }
        if (req == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Request body is required"))
                    .build();
        }
        if (req.name() != null && !req.name().isBlank()) {
            source.name = req.name().trim();
        }
        if (req.baseUrl() != null && !req.baseUrl().isBlank()) {
            String newUrl = req.baseUrl().trim();
            if (!newUrl.equals(source.baseUrl)) {
                source.baseUrl = newUrl;
                source.tlsStatus = TlsVerificationStatus.UNKNOWN;
                clearUntrustedCertMetadata(source);
            }
        }
        if (req.includeStopped() != null) {
            source.includeStopped = req.includeStopped();
        }
        if (req.cronSchedule() != null && !req.cronSchedule().isBlank()) {
            source.cronSchedule = req.cronSchedule().trim();
            source.nextRunAt =
                    cronScheduleCalculator.nextExecution(source.cronSchedule, "UTC", Instant.now());
        }
        if (req.enabled() != null) {
            source.enabled = req.enabled();
        }
        if (req.apiKey() != null && !req.apiKey().isBlank()) {
            encryptSecretIntoSource(source, req.apiKey());
        }
        source.updatedAt = Instant.now();
        source.persist();
        List<ContainerEnvironment> envs =
                ContainerEnvironment.list("source.id = ?1 order by name asc", source.id);
        return Response.ok(ContainerSourceDto.from(source, envs)).build();
    }

    @DELETE
    @Path("/{id}")
    @RolesAllowed("gnm-admin")
    @Transactional
    public Response delete(@PathParam("id") UUID id) {
        boolean deleted = ContainerSource.deleteById(id);
        if (!deleted) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Container source not found"))
                    .build();
        }
        auditService.recordSuccess(
                "CONTAINER_SOURCE_DELETED",
                "CONTAINER_SOURCE",
                id.toString(),
                Map.of("sourceId", id.toString()),
                httpRequest);
        return Response.noContent().build();
    }

    @POST
    @Path("/{id}/test")
    @Consumes(MediaType.WILDCARD)
    @RolesAllowed("gnm-admin")
    @RunOnVirtualThread
    @Transactional
    public Response testConnection(@PathParam("id") UUID id) {
        ContainerSource source = ContainerSource.findById(id);
        if (source == null) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Container source not found"))
                    .build();
        }
        if (source.sourceType != ContainerSourceType.PORTAINER) {
            return Response.status(Response.Status.NOT_IMPLEMENTED)
                    .entity(Map.of("error", "Only PORTAINER sources are supported in v1"))
                    .build();
        }

        ContainerSourceProvider.ConnectionTestResult result =
                portainerProvider.testConnection(source);
        source.tlsStatus = result.tlsStatus();
        source.lastCheckedAt = Instant.now();
        if (result.ok()) {
            source.lastError = null;
            clearUntrustedCertMetadata(source);
        } else if (result.tlsStatus() == TlsVerificationStatus.UNTRUSTED_CERT
                && result.untrustedCertificate() != null) {
            TlsTrustService.PeerCertificateInfo cert = result.untrustedCertificate();
            source.untrustedCertFingerprint = cert.sha256Fingerprint();
            source.untrustedCertSubject = cert.subjectDn();
            source.untrustedCertIssuer = cert.issuerDn();
            source.untrustedCertSans = cert.sans();
            source.untrustedCertNotBefore = cert.notBefore();
            source.untrustedCertNotAfter = cert.notAfter();
            source.lastError = result.message();
        } else {
            source.lastError = result.message();
        }
        source.updatedAt = Instant.now();
        source.persist();
        return Response.ok(result).build();
    }

    @POST
    @Path("/{id}/scan")
    @Consumes(MediaType.WILDCARD)
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @RunOnVirtualThread
    public Response triggerScan(@PathParam("id") UUID id) {
        try {
            ContainerUpdateOrchestrator.ScanSummary summary = orchestrator.scanSource(id);
            return Response.ok(summary).build();
        } catch (IllegalArgumentException e) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", e.getMessage()))
                    .build();
        } catch (Exception e) {
            return Response.status(Response.Status.INTERNAL_SERVER_ERROR)
                    .entity(Map.of("error", e.getMessage()))
                    .build();
        }
    }

    /**
     * Dedicated admin-only endpoint to trust a self-signed TLS certificate presented by a container
     * source. Never settable via general source update mass assignment.
     */
    @POST
    @Path("/{id}/trust-tls")
    @RolesAllowed("gnm-admin")
    @RunOnVirtualThread
    @Transactional
    public Response trustSourceTls(@PathParam("id") UUID id, TrustSourceTlsRequest req) {
        ContainerSource source = ContainerSource.findById(id);
        if (source == null) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Container source not found"))
                    .build();
        }
        if (req == null
                || req.expectedSha256Fingerprint() == null
                || req.expectedSha256Fingerprint().isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "expectedSha256Fingerprint is required"))
                    .build();
        }
        try {
            TlsTrustService.HostPort hp = TlsTrustService.parseHostPort(source.baseUrl, null);
            String actor =
                    securityIdentity != null && securityIdentity.getPrincipal() != null
                            ? securityIdentity.getPrincipal().getName()
                            : "admin";
            TrustedTlsCertificate saved =
                    tlsTrustService.trustCertificate(
                            hp.host(), hp.port(), req.expectedSha256Fingerprint(), actor);
            source.tlsStatus = TlsVerificationStatus.TRUSTED;
            source.lastError = null;
            clearUntrustedCertMetadata(source);
            source.updatedAt = Instant.now();
            source.persist();

            auditService.recordSuccess(
                    "CONTAINER_SOURCE_TLS_TRUSTED",
                    "CONTAINER_SOURCE",
                    source.id.toString(),
                    Map.of(
                            "host",
                            saved.host,
                            "port",
                            saved.port,
                            "sha256Fingerprint",
                            saved.sha256Fingerprint),
                    httpRequest);

            List<ContainerEnvironment> envs =
                    ContainerEnvironment.list("source.id = ?1 order by name asc", source.id);
            return Response.ok(ContainerSourceDto.from(source, envs)).build();
        } catch (IllegalArgumentException e) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", e.getMessage()))
                    .build();
        } catch (Exception e) {
            return Response.status(Response.Status.BAD_GATEWAY)
                    .entity(Map.of("error", e.getMessage()))
                    .build();
        }
    }

    @PUT
    @Path("/{sourceId}/environments/{envId}/device")
    @RolesAllowed("gnm-admin")
    @Transactional
    public Response linkEnvironmentToDevice(
            @PathParam("sourceId") UUID sourceId,
            @PathParam("envId") UUID envId,
            LinkDeviceRequest req) {
        ContainerEnvironment env = ContainerEnvironment.findById(envId);
        if (env == null || env.source == null || !sourceId.equals(env.source.id)) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Container environment not found"))
                    .build();
        }
        if (req == null || req.physicalDeviceId() == null) {
            env.physicalDevice = null;
        } else {
            PhysicalDevice device = PhysicalDevice.findById(req.physicalDeviceId());
            if (device == null) {
                return Response.status(Response.Status.NOT_FOUND)
                        .entity(Map.of("error", "Physical device not found"))
                        .build();
            }
            env.physicalDevice = device;
        }
        env.persist();
        return Response.ok(ContainerEnvironmentDto.from(env)).build();
    }

    private void encryptSecretIntoSource(ContainerSource source, String secret) {
        byte[] plaintext = secret.getBytes(StandardCharsets.UTF_8);
        try {
            VaultEngine.EncryptedRecord encrypted = vaultEngine.encrypt(plaintext);
            source.encryptedSecret = encrypted.ciphertext;
            source.secretNonce = encrypted.iv;
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
    }

    private static void clearUntrustedCertMetadata(ContainerSource source) {
        source.untrustedCertFingerprint = null;
        source.untrustedCertSubject = null;
        source.untrustedCertIssuer = null;
        source.untrustedCertSans = null;
        source.untrustedCertNotBefore = null;
        source.untrustedCertNotAfter = null;
    }
}
