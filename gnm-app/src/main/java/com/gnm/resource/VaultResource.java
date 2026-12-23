package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.auth.LoginThrottle;
import com.gnm.auth.Permissions;
import com.gnm.service.VaultEngine;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.util.Arrays;
import java.util.Map;

@Path("/api/vault")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed(Permissions.ROLE_ADMIN)
public class VaultResource {

    private static final String KEY_ERROR = "error";

    private final VaultEngine vaultEngine;
    private final LoginThrottle loginThrottle;
    private final AuditService auditService;

    public static class PasswordPayload {
        @Size(max = 128, message = "Passcode must be at most 128 characters")
        public char[] password;
    }

    @Inject
    public VaultResource(
            VaultEngine vaultEngine, LoginThrottle loginThrottle, AuditService auditService) {
        this.vaultEngine = vaultEngine;
        this.loginThrottle = loginThrottle;
        this.auditService = auditService;
    }

    @GET
    @Path("/status")
    public Response getStatus() {
        String envPassword = System.getenv("GNM_VAULT_PASSWORD");
        boolean autoUnsealEnabled = envPassword != null && !envPassword.trim().isEmpty();
        return Response.ok(
                        Map.of(
                                "initialized", vaultEngine.isInitialized(),
                                "sealed", !vaultEngine.isUnsealed(),
                                "autoUnsealEnabled", autoUnsealEnabled))
                .build();
    }

    @POST
    @Path("/init")
    public Response initialize(
            @Valid PasswordPayload payload, @Context HttpServerRequest httpRequest) {
        char[] passcode = payload != null ? payload.password : null;
        try {
            if (passcode == null || isBlankChars(passcode)) {
                return Response.status(Response.Status.BAD_REQUEST)
                        .entity(Map.of(KEY_ERROR, "Vault password is required"))
                        .build();
            }
            if (vaultEngine.isInitialized()) {
                auditService.recordFailure(
                        null,
                        "VAULT_INIT",
                        "VAULT",
                        "master",
                        "DENIED",
                        "ALREADY_INITIALIZED",
                        null,
                        httpRequest);
                return Response.status(Response.Status.CONFLICT)
                        .entity(Map.of(KEY_ERROR, "Vault already initialized"))
                        .build();
            }
            String clientIp = extractClientIp(httpRequest);
            if (loginThrottle.isVaultBlocked(clientIp)) {
                auditService.recordFailure(
                        null,
                        "VAULT_INIT",
                        "VAULT",
                        "master",
                        "DENIED",
                        "THROTTLED",
                        null,
                        httpRequest);
                return Response.status(429)
                        .entity(Map.of(KEY_ERROR, "Too many vault attempts. Try again later."))
                        .build();
            }
            vaultEngine.initializeVault(passcode);
            loginThrottle.recordVaultSuccess(clientIp);
            auditService.recordSuccess("VAULT_INIT", "VAULT", "master", null, httpRequest);
            return Response.ok(Map.of("success", true)).build();
        } finally {
            if (passcode != null) {
                Arrays.fill(passcode, '\0');
            }
        }
    }

    @POST
    @Path("/unseal")
    public Response unseal(@Valid PasswordPayload payload, @Context HttpServerRequest httpRequest) {
        char[] passcode = payload != null ? payload.password : null;
        try {
            if (passcode == null || isBlankChars(passcode)) {
                return Response.status(Response.Status.BAD_REQUEST)
                        .entity(Map.of(KEY_ERROR, "Vault password is required"))
                        .build();
            }
            if (!vaultEngine.isInitialized()) {
                return Response.status(Response.Status.BAD_REQUEST)
                        .entity(Map.of(KEY_ERROR, "Vault not initialized"))
                        .build();
            }
            String clientIp = extractClientIp(httpRequest);
            if (loginThrottle.isVaultBlocked(clientIp)) {
                auditService.recordFailure(
                        null,
                        "VAULT_UNSEAL",
                        "VAULT",
                        "master",
                        "DENIED",
                        "THROTTLED",
                        null,
                        httpRequest);
                return Response.status(429)
                        .entity(
                                Map.of(
                                        KEY_ERROR,
                                        "Too many failed vault unseal attempts. Try again later."))
                        .build();
            }

            boolean success = vaultEngine.unsealVault(passcode);
            if (success) {
                loginThrottle.recordVaultSuccess(clientIp);
                auditService.recordSuccess("VAULT_UNSEAL", "VAULT", "master", null, httpRequest);
                return Response.ok(Map.of("success", true)).build();
            }
            loginThrottle.recordVaultFailure(clientIp);
            auditService.recordFailure(
                    null,
                    "VAULT_UNSEAL",
                    "VAULT",
                    "master",
                    "DENIED",
                    "INVALID_PASSCODE",
                    null,
                    httpRequest);
            return Response.status(Response.Status.UNAUTHORIZED)
                    .entity(Map.of(KEY_ERROR, "Invalid server passcode"))
                    .build();
        } finally {
            if (passcode != null) {
                Arrays.fill(passcode, '\0');
            }
        }
    }

    @POST
    @Path("/lock")
    public Response lock(@Context HttpServerRequest httpRequest) {
        vaultEngine.lockVault();
        auditService.recordSuccess("VAULT_LOCK", "VAULT", "master", null, httpRequest);
        return Response.ok(Map.of("success", true)).build();
    }

    private static boolean isBlankChars(char[] chars) {
        for (char c : chars) {
            if (!Character.isWhitespace(c) && c != '\0') {
                return false;
            }
        }
        return true;
    }

    private static String extractClientIp(HttpServerRequest request) {
        if (request == null || request.remoteAddress() == null) {
            return "unknown";
        }
        return request.remoteAddress().hostAddress();
    }
}
