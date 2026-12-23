package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.auth.Permissions;
import com.gnm.dto.SettingDto;
import com.gnm.dto.UpdateSettingRequest;
import com.gnm.model.GlobalSetting;
import com.gnm.notify.NotificationDispatcher;
import com.gnm.service.SettingsService;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.net.NetworkInterface;
import java.net.SocketException;
import java.util.Collections;
import java.util.List;
import java.util.Map;

@Path("/api/settings")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed(Permissions.ROLE_ADMIN)
public class SettingsResource {

    private final SettingsService settingsService;
    private final AuditService auditService;
    @Inject NotificationDispatcher notificationDispatcher;

    @Inject
    public SettingsResource(SettingsService settingsService, AuditService auditService) {
        this.settingsService = settingsService;
        this.auditService = auditService;
    }

    @GET
    public List<SettingDto> getAllSettings() {
        return settingsService.listAll();
    }

    @PUT
    @Path("/{key}")
    public Response updateSetting(
            @PathParam("key") String key,
            UpdateSettingRequest update,
            @Context HttpServerRequest httpRequest) {
        if (update == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Request body is required"))
                    .build();
        }
        try {
            SettingDto updated = settingsService.updateSetting(key, update.value());
            Map<String, Object> auditDetails = new java.util.LinkedHashMap<>();
            boolean secretKey =
                    key != null
                            && (key.toLowerCase().contains("secret")
                                    || key.toLowerCase().contains("password")
                                    || key.toLowerCase().contains("token"));
            auditDetails.put("key", key);
            auditDetails.put("value", secretKey ? "[REDACTED]" : updated.value());
            auditService.recordSuccess("SETTING_UPDATE", "SETTING", key, auditDetails, httpRequest);
            return Response.ok(updated).build();
        } catch (IllegalArgumentException e) {
            auditService.recordFailure(
                    null,
                    "SETTING_UPDATE",
                    "SETTING",
                    key,
                    "ERROR",
                    "INVALID_SETTING",
                    null,
                    httpRequest);
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", e.getMessage()))
                    .build();
        }
    }

    @GET
    @Path("/interfaces")
    public List<String> getNetworkInterfaces() throws SocketException {
        return Collections.list(NetworkInterface.getNetworkInterfaces()).stream()
                .filter(
                        ni -> {
                            try {
                                return ni.isUp() && !ni.isLoopback();
                            } catch (SocketException e) {
                                return false;
                            }
                        })
                .map(NetworkInterface::getName)
                .toList();
    }

    @GET
    @Path("/public/oidc")
    @PermitAll
    public Map<String, String> getPublicOidcSettings() {
        GlobalSetting enabled = GlobalSetting.findById("oidc.enabled");
        GlobalSetting url = GlobalSetting.findById("oidc.authority.url");
        GlobalSetting clientId = GlobalSetting.findById("oidc.client.id");
        GlobalSetting roleClaimPath = GlobalSetting.findById("oidc.role.claim.path");

        return Map.of(
                "enabled",
                enabled != null && "true".equalsIgnoreCase(enabled.value) ? "true" : "false",
                "authority",
                url != null && url.value != null ? url.value : "",
                "clientId",
                clientId != null && clientId.value != null ? clientId.value : "",
                "roleClaimPath",
                roleClaimPath != null
                                && roleClaimPath.value != null
                                && !roleClaimPath.value.isBlank()
                        ? roleClaimPath.value
                        : "groups");
    }

    @GET
    @Path("/setup-status")
    @RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR, Permissions.ROLE_VIEWER})
    @jakarta.transaction.Transactional(jakarta.transaction.Transactional.TxType.SUPPORTS)
    public Map<String, Object> getSetupStatus() {
        GlobalSetting completed = GlobalSetting.findById("gnm.setup.completed");
        GlobalSetting subnet = GlobalSetting.findById("gnm.subnet");
        boolean isCompleted = completed != null && "true".equalsIgnoreCase(completed.value);
        return Map.of(
                "setupCompleted",
                isCompleted,
                "subnetConfigured",
                subnet != null && subnet.value != null && !subnet.value.isBlank());
    }

    @POST
    @Path("/setup-complete")
    @Consumes(MediaType.WILDCARD)
    public Map<String, Object> markSetupComplete(@Context HttpServerRequest httpRequest) {
        settingsService.updateSetting("gnm.setup.completed", "true");
        auditService.recordSuccess(
                "SETUP_COMPLETE",
                "SETTING",
                "gnm.setup.completed",
                Map.of("value", "true"),
                httpRequest);
        return Map.of("setupCompleted", true);
    }

    @POST
    @Path("/notifications/test")
    @Consumes(MediaType.WILDCARD)
    public Response sendTestNotification(@Context HttpServerRequest httpRequest) {
        Map<String, Object> result =
                notificationDispatcher != null
                        ? notificationDispatcher.sendTestAlert()
                        : Map.of("attempted", 0, "succeeded", 0, "failed", 0);
        auditService.recordSuccess("NOTIFICATION_TEST", "NOTIFY", "all", result, httpRequest);
        return Response.ok(result).build();
    }
}
