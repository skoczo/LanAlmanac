package com.gnm.auth;

import com.gnm.audit.AuditService;
import com.gnm.model.PhysicalDevice;
import io.quarkus.security.identity.SecurityIdentity;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotEmpty;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Size;
import jakarta.ws.rs.Consumes;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.Path;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.Produces;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

/** Admin-only REST API for managing device groups and per-device/per-group access grants. */
@Path("/api/access")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed(Permissions.ROLE_ADMIN)
public class AccessControlResource {

    public record GroupCreateRequest(
            @NotBlank @Size(max = 128) String name, @Size(max = 512) String description) {}

    public record GroupMemberRequest(@NotNull UUID deviceId) {}

    public record GroupDto(
            UUID id, String name, String description, Instant createdAt, List<UUID> memberIds) {}

    public record GrantCreateRequest(
            @NotNull AccessGrant.SubjectType subjectType,
            @NotBlank @Size(max = 128) String subjectId,
            @NotNull AccessGrant.ScopeType scopeType,
            UUID scopeId,
            @NotEmpty Set<String> permissions,
            Instant expiresAt) {}

    public record GrantDto(
            UUID id,
            AccessGrant.SubjectType subjectType,
            String subjectId,
            AccessGrant.ScopeType scopeType,
            UUID scopeId,
            Set<String> permissions,
            String createdBy,
            Instant createdAt,
            Instant expiresAt) {

        static GrantDto from(AccessGrant g) {
            return new GrantDto(
                    g.id,
                    g.subjectType,
                    g.subjectId,
                    g.scopeType,
                    g.scopeId,
                    g.permissions == null ? Set.of() : Set.copyOf(g.permissions),
                    g.createdBy,
                    g.createdAt,
                    g.expiresAt);
        }
    }

    private final AuditService auditService;
    private final SecurityIdentity securityIdentity;
    private final Clock clock;

    @Inject
    public AccessControlResource(
            AuditService auditService, SecurityIdentity securityIdentity, Clock clock) {
        this.auditService = auditService;
        this.securityIdentity = securityIdentity;
        this.clock = clock;
    }

    @GET
    @Path("/groups")
    @Transactional(Transactional.TxType.SUPPORTS)
    public List<GroupDto> listGroups() {
        List<DeviceGroup> groups = DeviceGroup.list("order by name asc");
        return groups.stream()
                .map(
                        g -> {
                            List<UUID> memberIds =
                                    DeviceGroupMember.<DeviceGroupMember>list("groupId", g.id)
                                            .stream()
                                            .map(m -> m.deviceId)
                                            .toList();
                            return new GroupDto(
                                    g.id, g.name, g.description, g.createdAt, memberIds);
                        })
                .toList();
    }

    @POST
    @Path("/groups")
    @Transactional
    public Response createGroup(
            @Valid GroupCreateRequest req, @Context HttpServerRequest httpRequest) {
        if (DeviceGroup.find("name", req.name().trim()).firstResult() != null) {
            return Response.status(Response.Status.CONFLICT)
                    .entity(Map.of("error", "Group name already exists"))
                    .build();
        }
        DeviceGroup group = new DeviceGroup();
        group.name = req.name().trim();
        group.description = req.description();
        group.createdAt = clock.instant();
        group.persist();

        auditService.recordSuccess(
                "ACCESS_GROUP_CREATE",
                "GROUP",
                String.valueOf(group.id),
                Map.of("name", group.name),
                httpRequest);

        return Response.status(Response.Status.CREATED)
                .entity(
                        new GroupDto(
                                group.id,
                                group.name,
                                group.description,
                                group.createdAt,
                                List.of()))
                .build();
    }

    @DELETE
    @Path("/groups/{groupId}")
    @Transactional
    public Response deleteGroup(
            @PathParam("groupId") UUID groupId, @Context HttpServerRequest httpRequest) {
        DeviceGroup group = DeviceGroup.findById(groupId);
        if (group == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        String name = group.name;
        AccessGrant.delete("scopeType = ?1 and scopeId = ?2", AccessGrant.ScopeType.GROUP, groupId);
        group.delete();
        auditService.recordSuccess(
                "ACCESS_GROUP_DELETE",
                "GROUP",
                groupId.toString(),
                Map.of("name", name),
                httpRequest);
        return Response.noContent().build();
    }

    @POST
    @Path("/groups/{groupId}/members")
    @Transactional
    public Response addMember(
            @PathParam("groupId") UUID groupId,
            @Valid GroupMemberRequest req,
            @Context HttpServerRequest httpRequest) {
        if (DeviceGroup.findById(groupId) == null
                || PhysicalDevice.findById(req.deviceId()) == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        if (DeviceGroupMember.findById(new DeviceGroupMember.MemberKey(groupId, req.deviceId()))
                == null) {
            DeviceGroupMember m = new DeviceGroupMember();
            m.groupId = groupId;
            m.deviceId = req.deviceId();
            m.persist();
            auditService.recordSuccess(
                    "ACCESS_GROUP_ADD_MEMBER",
                    "GROUP",
                    groupId.toString(),
                    Map.of("deviceId", req.deviceId().toString()),
                    httpRequest);
        }
        return Response.ok(Map.of("groupId", groupId, "deviceId", req.deviceId())).build();
    }

    @DELETE
    @Path("/groups/{groupId}/members/{deviceId}")
    @Transactional
    public Response removeMember(
            @PathParam("groupId") UUID groupId,
            @PathParam("deviceId") UUID deviceId,
            @Context HttpServerRequest httpRequest) {
        DeviceGroupMember.deleteById(new DeviceGroupMember.MemberKey(groupId, deviceId));
        auditService.recordSuccess(
                "ACCESS_GROUP_REMOVE_MEMBER",
                "GROUP",
                groupId.toString(),
                Map.of("deviceId", deviceId.toString()),
                httpRequest);
        return Response.noContent().build();
    }

    @GET
    @Path("/grants")
    @Transactional(Transactional.TxType.SUPPORTS)
    public List<GrantDto> listGrants() {
        return AccessGrant.<AccessGrant>list("order by createdAt desc").stream()
                .map(GrantDto::from)
                .toList();
    }

    @POST
    @Path("/grants")
    @Transactional
    public Response createGrant(
            @Valid GrantCreateRequest req, @Context HttpServerRequest httpRequest) {
        if (req.scopeType() != AccessGrant.ScopeType.ALL && req.scopeId() == null) {
            throw new IllegalArgumentException("scopeId is required for GROUP or DEVICE grants");
        }
        Set<String> cleanedPerms = new LinkedHashSet<>();
        for (String p : req.permissions()) {
            if (!Permissions.ALL_DEVICE_PERMISSIONS.contains(p)) {
                throw new IllegalArgumentException("Unknown device permission: " + p);
            }
            cleanedPerms.add(p);
        }

        AccessGrant grant = new AccessGrant();
        grant.subjectType = req.subjectType();
        grant.subjectId = req.subjectId().trim();
        grant.scopeType = req.scopeType();
        grant.scopeId = req.scopeType() == AccessGrant.ScopeType.ALL ? null : req.scopeId();
        grant.permissions = cleanedPerms;
        grant.createdBy =
                securityIdentity != null && securityIdentity.getPrincipal() != null
                        ? securityIdentity.getPrincipal().getName()
                        : "admin";
        grant.createdAt = clock.instant();
        grant.expiresAt = req.expiresAt();
        grant.persist();

        auditService.recordSuccess(
                "ACCESS_GRANT_CREATE",
                "GRANT",
                grant.id.toString(),
                Map.of(
                        "subject", grant.subjectType + ":" + grant.subjectId,
                        "scope", grant.scopeType + ":" + grant.scopeId),
                httpRequest);

        return Response.status(Response.Status.CREATED).entity(GrantDto.from(grant)).build();
    }

    @DELETE
    @Path("/grants/{grantId}")
    @Transactional
    public Response deleteGrant(
            @PathParam("grantId") UUID grantId, @Context HttpServerRequest httpRequest) {
        AccessGrant grant = AccessGrant.findById(grantId);
        if (grant == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        grant.delete();
        auditService.recordSuccess(
                "ACCESS_GRANT_DELETE", "GRANT", grantId.toString(), null, httpRequest);
        return Response.noContent().build();
    }
}
