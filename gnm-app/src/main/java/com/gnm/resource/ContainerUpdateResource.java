package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.containers.changelog.ChangelogService;
import com.gnm.containers.model.ContainerAvailableUpdate;
import com.gnm.containers.model.ContainerEnvironment;
import com.gnm.containers.model.ContainerImageRepoOverride;
import com.gnm.containers.model.ContainerPinPolicy;
import com.gnm.containers.model.ContainerUpdateType;
import com.gnm.containers.model.ContainerWorkload;
import com.gnm.containers.model.VcsProvider;
import com.gnm.containers.service.ContainerUpdateOrchestrator;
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
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;

@Path("/api/containers")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed({"gnm-admin", "gnm-operator", "gnm-viewer"})
public class ContainerUpdateResource {

    private final ContainerUpdateOrchestrator orchestrator;
    private final AuditService auditService;

    @Context HttpServerRequest httpRequest;

    @Inject
    public ContainerUpdateResource(
            ContainerUpdateOrchestrator orchestrator, AuditService auditService) {
        this.orchestrator = orchestrator;
        this.auditService = auditService;
    }

    public record ContainerUpdateDetailDto(
            UUID id,
            String currentTag,
            String currentVersion,
            String currentDigest,
            String targetTag,
            String targetVersion,
            String targetDigest,
            ContainerUpdateType updateType,
            String repoUrl,
            String changelogUrl,
            String releaseNotesMarkdown,
            Instant checkedAt) {
        public static ContainerUpdateDetailDto from(ContainerAvailableUpdate u) {
            if (u == null) {
                return null;
            }
            return new ContainerUpdateDetailDto(
                    u.id,
                    u.currentTag,
                    u.currentVersion,
                    u.currentDigest,
                    u.targetTag,
                    u.targetVersion,
                    u.targetDigest,
                    u.updateType,
                    u.repoUrl,
                    u.changelogUrl,
                    u.releaseNotesMarkdown,
                    u.checkedAt);
        }
    }

    public record ContainerWorkloadDto(
            UUID id,
            UUID sourceId,
            String sourceName,
            UUID environmentId,
            String environmentName,
            String environmentType,
            UUID physicalDeviceId,
            String physicalDeviceName,
            String externalId,
            String name,
            String namespace,
            String workloadKind,
            String imageReference,
            String imageRepository,
            String imageTag,
            String imageDigest,
            String currentVersion,
            String ociSourceUrl,
            String state,
            ContainerPinPolicy pinPolicy,
            String ignoredTargetVersion,
            Instant lastSeenAt,
            ContainerUpdateDetailDto availableUpdate) {}

    public record UpdateWorkloadPolicyRequest(
            ContainerPinPolicy pinPolicy, String ignoredTargetVersion) {}

    public record RepoOverrideDto(
            UUID id,
            String imageRepository,
            VcsProvider vcsProvider,
            String repoUrl,
            Instant updatedAt) {
        public static RepoOverrideDto from(ContainerImageRepoOverride o) {
            return new RepoOverrideDto(
                    o.id, o.imageRepository, o.vcsProvider, o.repoUrl, o.updatedAt);
        }
    }

    public record UpsertRepoOverrideRequest(String imageRepository, String repoUrl) {}

    @GET
    @Path("/workloads")
    public List<ContainerWorkloadDto> listWorkloads(
            @QueryParam("sourceId") UUID sourceId,
            @QueryParam("deviceId") UUID deviceId,
            @QueryParam("updatesOnly") Boolean updatesOnly,
            @QueryParam("updateType") ContainerUpdateType updateType) {
        List<ContainerWorkload> workloads = ContainerWorkload.list("order by name asc");
        Map<UUID, ContainerAvailableUpdate> updatesByWorkloadId =
                ContainerAvailableUpdate.<ContainerAvailableUpdate>listAll().stream()
                        .filter(u -> u.workload != null)
                        .collect(
                                Collectors.toMap(
                                        u -> u.workload.id, Function.identity(), (a, b) -> a));

        return workloads.stream()
                .filter(
                        w ->
                                sourceId == null
                                        || (w.environment != null
                                                && w.environment.source != null
                                                && sourceId.equals(w.environment.source.id)))
                .filter(
                        w ->
                                deviceId == null
                                        || (w.environment != null
                                                && w.environment.physicalDevice != null
                                                && deviceId.equals(
                                                        w.environment.physicalDevice.id)))
                .map(w -> toDto(w, updatesByWorkloadId.get(w.id)))
                .filter(dto -> !Boolean.TRUE.equals(updatesOnly) || dto.availableUpdate() != null)
                .filter(
                        dto ->
                                updateType == null
                                        || (dto.availableUpdate() != null
                                                && updateType
                                                        == dto.availableUpdate().updateType()))
                .toList();
    }

    @GET
    @Path("/devices/{deviceId}")
    public List<ContainerWorkloadDto> listForDevice(@PathParam("deviceId") UUID deviceId) {
        return listWorkloads(null, deviceId, false, null);
    }

    @POST
    @Path("/sources/{sourceId}/scan")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @RunOnVirtualThread
    public Response triggerScan(@PathParam("sourceId") UUID sourceId) {
        try {
            ContainerUpdateOrchestrator.ScanSummary summary = orchestrator.scanSource(sourceId);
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

    @PUT
    @Path("/workloads/{workloadId}/policy")
    @RolesAllowed({"gnm-admin", "gnm-operator"})
    @Transactional
    public Response updateWorkloadPolicy(
            @PathParam("workloadId") UUID workloadId, UpdateWorkloadPolicyRequest req) {
        ContainerWorkload workload = ContainerWorkload.findById(workloadId);
        if (workload == null) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Container workload not found"))
                    .build();
        }
        if (req == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Request body is required"))
                    .build();
        }
        if (req.pinPolicy() != null) {
            workload.pinPolicy = req.pinPolicy();
            if (req.pinPolicy() == ContainerPinPolicy.IGNORED) {
                ContainerAvailableUpdate.delete("workload.id", workload.id);
            }
        }
        if (req.ignoredTargetVersion() != null) {
            String v = req.ignoredTargetVersion().trim();
            workload.ignoredTargetVersion = v.isEmpty() ? null : v;
            if (workload.ignoredTargetVersion != null) {
                ContainerAvailableUpdate existing =
                        ContainerAvailableUpdate.find("workload.id", workload.id).firstResult();
                if (existing != null
                        && (workload.ignoredTargetVersion.equalsIgnoreCase(existing.targetVersion)
                                || workload.ignoredTargetVersion.equalsIgnoreCase(
                                        existing.targetTag))) {
                    existing.delete();
                }
            }
        }
        workload.persist();
        ContainerAvailableUpdate update =
                ContainerAvailableUpdate.find("workload.id", workload.id).firstResult();
        return Response.ok(toDto(workload, update)).build();
    }

    @GET
    @Path("/repo-overrides")
    public List<RepoOverrideDto> listRepoOverrides() {
        return ContainerImageRepoOverride.<ContainerImageRepoOverride>list(
                        "order by imageRepository asc")
                .stream()
                .map(RepoOverrideDto::from)
                .toList();
    }

    @POST
    @Path("/repo-overrides")
    @RolesAllowed("gnm-admin")
    @Transactional
    public Response upsertRepoOverride(UpsertRepoOverrideRequest req) {
        if (req == null
                || req.imageRepository() == null
                || req.imageRepository().isBlank()
                || req.repoUrl() == null
                || req.repoUrl().isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "imageRepository and repoUrl are required"))
                    .build();
        }
        Optional<ChangelogService.ResolvedRepo> parsed =
                ChangelogService.parseRepoUrl(req.repoUrl());
        if (parsed.isEmpty()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(
                            Map.of(
                                    "error",
                                    "repoUrl must be a valid GitHub or GitLab repository URL"))
                    .build();
        }
        String repoKey = req.imageRepository().trim();
        ContainerImageRepoOverride existing =
                ContainerImageRepoOverride.find("imageRepository", repoKey).firstResult();
        boolean created = existing == null;
        if (created) {
            existing = new ContainerImageRepoOverride();
            existing.imageRepository = repoKey;
        }
        existing.vcsProvider = parsed.get().provider();
        existing.repoUrl = parsed.get().repoUrl();
        existing.updatedAt = Instant.now();
        existing.persist();

        auditService.recordSuccess(
                "CONTAINER_REPO_OVERRIDE_SAVED",
                "CONTAINER_IMAGE_REPO_OVERRIDE",
                existing.id.toString(),
                Map.of("imageRepository", existing.imageRepository, "repoUrl", existing.repoUrl),
                httpRequest);

        return Response.status(created ? Response.Status.CREATED : Response.Status.OK)
                .entity(RepoOverrideDto.from(existing))
                .build();
    }

    @DELETE
    @Path("/repo-overrides/{id}")
    @RolesAllowed("gnm-admin")
    @Transactional
    public Response deleteRepoOverride(@PathParam("id") UUID id) {
        boolean deleted = ContainerImageRepoOverride.deleteById(id);
        if (!deleted) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Repo override not found"))
                    .build();
        }
        return Response.noContent().build();
    }

    private static ContainerWorkloadDto toDto(
            ContainerWorkload w, ContainerAvailableUpdate update) {
        ContainerEnvironment env = w.environment;
        return new ContainerWorkloadDto(
                w.id,
                env != null && env.source != null ? env.source.id : null,
                env != null && env.source != null ? env.source.name : null,
                env != null ? env.id : null,
                env != null ? env.name : null,
                env != null ? env.environmentType : null,
                env != null && env.physicalDevice != null ? env.physicalDevice.id : null,
                env != null && env.physicalDevice != null ? env.physicalDevice.displayName : null,
                w.externalId,
                w.name,
                w.namespace,
                w.workloadKind,
                w.imageReference,
                w.imageRepository,
                w.imageTag,
                w.imageDigest,
                w.currentVersion,
                w.ociSourceUrl,
                w.state,
                w.pinPolicy,
                w.ignoredTargetVersion,
                w.lastSeenAt,
                ContainerUpdateDetailDto.from(update));
    }
}
