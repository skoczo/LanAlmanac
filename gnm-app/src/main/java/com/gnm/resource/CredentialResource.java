package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.auth.Permissions;
import com.gnm.model.Credential;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialCategory;
import com.gnm.model.enums.CredentialType;
import com.gnm.service.VaultEngine;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.validation.Valid;
import jakarta.validation.constraints.Size;
import jakarta.ws.rs.*;
import jakarta.ws.rs.core.Context;
import jakarta.ws.rs.core.MediaType;
import jakarta.ws.rs.core.Response;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Path("/api/credentials")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed({Permissions.ROLE_ADMIN, Permissions.ROLE_OPERATOR})
public class CredentialResource {

    private static final String KEY_ERROR = "error";
    private static final String MSG_VAULT_SEALED = "Vault is sealed";
    private static final String KEY_SECRET = "secret";
    private static final String KEY_LABEL = "label";
    private static final String KEY_TYPE = "type";
    private static final String KEY_USERNAME = "username";
    private static final String KEY_PORT = "port";
    private static final String KEY_CATEGORIES = "categories";
    private static final String KEY_REASSIGN_EXCLUSIVE = "reassignExclusiveCategories";

    private final VaultEngine vaultEngine;
    private final AuditService auditService;

    @Inject com.gnm.auth.AccessPolicy accessPolicy;
    @Inject io.quarkus.security.identity.SecurityIdentity securityIdentity;

    public static class CredentialUpsertRequest {
        @Size(max = 128, message = "Label must be at most 128 characters")
        public String label;

        public String type;

        @Size(max = 128, message = "Username must be at most 128 characters")
        public String username;

        public Integer port;

        @Size(max = 8192, message = "Secret must be at most 8192 characters")
        public String secret;

        public Object categories;
        public Boolean reassignExclusiveCategories;
    }

    @GET
    @Path("/device/{deviceId}")
    public Response getCredentials(@PathParam("deviceId") UUID deviceId) {
        accessPolicy.requireCan(securityIdentity, Permissions.CREDENTIAL_USE, deviceId);
        List<Credential> creds = Credential.find("physicalDevice.id", deviceId).list();
        List<Map<String, Object>> response =
                creds.stream()
                        .map(
                                c -> {
                                    Map<String, Object> map = new HashMap<>();
                                    map.put("id", c.id);
                                    map.put(KEY_LABEL, c.label);
                                    map.put(KEY_TYPE, c.credentialType);
                                    map.put(KEY_USERNAME, c.username == null ? "" : c.username);
                                    map.put(KEY_PORT, c.port == null ? "" : c.port);
                                    map.put(
                                            KEY_CATEGORIES,
                                            c.categories == null
                                                    ? List.of()
                                                    : c.categories.stream()
                                                            .map(Enum::name)
                                                            .sorted()
                                                            .toList());
                                    map.put("createdAt", c.createdAt);
                                    return map;
                                })
                        .toList();
        return Response.ok(response).build();
    }

    @POST
    @Path("/device/{deviceId}")
    @Transactional
    public Response addCredential(
            @PathParam("deviceId") UUID deviceId,
            @Valid CredentialUpsertRequest payload,
            @Context HttpServerRequest httpRequest) {
        accessPolicy.requireCan(securityIdentity, Permissions.DEVICE_EDIT, deviceId);
        if (!vaultEngine.isUnsealed()) {
            auditService.recordFailure(
                    null,
                    "CREDENTIAL_CREATE",
                    "DEVICE",
                    deviceId.toString(),
                    "DENIED",
                    "VAULT_SEALED",
                    null,
                    httpRequest);
            return Response.status(Response.Status.FORBIDDEN)
                    .entity(Map.of(KEY_ERROR, MSG_VAULT_SEALED))
                    .build();
        }
        if (payload == null) {
            throw new IllegalArgumentException("Request body is required");
        }

        PhysicalDevice device = PhysicalDevice.findById(deviceId);
        if (device == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }

        if (payload.type == null || payload.type.isBlank()) {
            throw new IllegalArgumentException("Credential type is required");
        }
        CredentialType credentialType;
        try {
            credentialType = CredentialType.valueOf(payload.type.trim().toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Invalid credential type: " + payload.type);
        }

        Set<CredentialCategory> parsedCategories = parseCategories(payload.categories);

        boolean reassign = Boolean.TRUE.equals(payload.reassignExclusiveCategories);
        List<Credential> existingDeviceCreds =
                Credential.find("physicalDevice.id", deviceId).list();
        try {
            enforceExclusiveCategories(parsedCategories, existingDeviceCreds, null, reassign);
        } catch (IllegalStateException e) {
            return Response.status(Response.Status.CONFLICT)
                    .entity(Map.of(KEY_ERROR, e.getMessage()))
                    .build();
        }

        Credential cred = new Credential();
        cred.physicalDevice = device;
        cred.label = payload.label;
        cred.credentialType = credentialType;
        cred.username = payload.username;
        if (payload.port != null) {
            if (payload.port < 1 || payload.port > 65535) {
                throw new IllegalArgumentException("Port must be between 1 and 65535");
            }
            cred.port = payload.port;
        }
        cred.categories = parsedCategories;

        String secret = payload.secret;
        if (secret != null && !secret.isEmpty()) {
            VaultEngine.EncryptedRecord encrypted =
                    vaultEngine.encrypt(secret.getBytes(StandardCharsets.UTF_8));
            cred.encryptedPayload = encrypted.ciphertext;
            cred.noncePayload = encrypted.iv;
        } else {
            cred.encryptedPayload = new byte[0];
            cred.noncePayload = new byte[0];
        }

        cred.createdAt = Instant.now();
        cred.updatedAt = Instant.now();
        cred.persist();

        auditService.recordSuccess(
                "CREDENTIAL_CREATE",
                "CREDENTIAL",
                cred.id != null ? cred.id.toString() : null,
                Map.of(
                        "deviceId",
                        deviceId.toString(),
                        "label",
                        cred.label != null ? cred.label : "",
                        "type",
                        cred.credentialType.name()),
                httpRequest);

        return Response.ok(Map.of("id", cred.id)).build();
    }

    @GET
    @Path("/{id}/reveal")
    @RolesAllowed(Permissions.ROLE_ADMIN)
    public Response revealCredential(
            @PathParam("id") UUID id, @Context HttpServerRequest httpRequest) {
        Credential cred = Credential.findById(id);
        if (cred == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        if (cred.physicalDevice != null) {
            accessPolicy.requireCan(
                    securityIdentity, Permissions.CREDENTIAL_REVEAL, cred.physicalDevice.id);
        }
        if (!vaultEngine.isUnsealed()) {
            auditService.recordFailure(
                    null,
                    "CREDENTIAL_REVEAL",
                    "CREDENTIAL",
                    id.toString(),
                    "DENIED",
                    "VAULT_SEALED",
                    null,
                    httpRequest);
            return Response.status(Response.Status.FORBIDDEN)
                    .entity(Map.of(KEY_ERROR, MSG_VAULT_SEALED))
                    .build();
        }

        if (cred.encryptedPayload == null || cred.encryptedPayload.length == 0) {
            auditService.recordSuccess(
                    "CREDENTIAL_REVEAL",
                    "CREDENTIAL",
                    id.toString(),
                    Map.of("label", cred.label != null ? cred.label : ""),
                    httpRequest);
            return Response.ok(Map.of(KEY_SECRET, "")).build();
        }

        try {
            byte[] plaintext = vaultEngine.decrypt(cred.encryptedPayload, cred.noncePayload);
            String secretStr = new String(plaintext, StandardCharsets.UTF_8);
            auditService.recordSuccess(
                    "CREDENTIAL_REVEAL",
                    "CREDENTIAL",
                    id.toString(),
                    Map.of(
                            "label",
                            cred.label != null ? cred.label : "",
                            "deviceId",
                            cred.physicalDevice != null ? cred.physicalDevice.id.toString() : ""),
                    httpRequest);
            return Response.ok(Map.of(KEY_SECRET, secretStr)).build();
        } catch (Exception e) {
            auditService.recordFailure(
                    null,
                    "CREDENTIAL_REVEAL",
                    "CREDENTIAL",
                    id.toString(),
                    "ERROR",
                    "DECRYPTION_FAILED",
                    null,
                    httpRequest);
            return Response.status(Response.Status.INTERNAL_SERVER_ERROR)
                    .entity(Map.of(KEY_ERROR, "Decryption failed"))
                    .build();
        }
    }

    @DELETE
    @Path("/{id}")
    @Transactional
    public Response deleteCredential(
            @PathParam("id") UUID id, @Context HttpServerRequest httpRequest) {
        Credential cred = Credential.findById(id);
        if (cred != null) {
            if (cred.physicalDevice != null) {
                accessPolicy.requireCan(
                        securityIdentity, Permissions.DEVICE_EDIT, cred.physicalDevice.id);
            }
            String label = cred.label != null ? cred.label : "";
            cred.delete();
            auditService.recordSuccess(
                    "CREDENTIAL_DELETE",
                    "CREDENTIAL",
                    id.toString(),
                    Map.of("label", label),
                    httpRequest);
        }
        return Response.noContent().build();
    }

    @PUT
    @Path("/{id}")
    @Transactional
    public Response updateCredential(
            @PathParam("id") UUID id,
            @Valid CredentialUpsertRequest payload,
            @Context HttpServerRequest httpRequest) {
        Credential cred = Credential.findById(id);
        if (cred == null) {
            return Response.status(Response.Status.NOT_FOUND).build();
        }
        if (cred.physicalDevice != null) {
            accessPolicy.requireCan(
                    securityIdentity, Permissions.DEVICE_EDIT, cred.physicalDevice.id);
        }
        if (!vaultEngine.isUnsealed()) {
            auditService.recordFailure(
                    null,
                    "CREDENTIAL_UPDATE",
                    "CREDENTIAL",
                    id.toString(),
                    "DENIED",
                    "VAULT_SEALED",
                    null,
                    httpRequest);
            return Response.status(Response.Status.FORBIDDEN)
                    .entity(Map.of(KEY_ERROR, MSG_VAULT_SEALED))
                    .build();
        }
        if (payload == null) {
            throw new IllegalArgumentException("Request body is required");
        }

        if (payload.categories != null) {
            Set<CredentialCategory> parsedCategories = parseCategories(payload.categories);
            boolean reassign = Boolean.TRUE.equals(payload.reassignExclusiveCategories);
            List<Credential> existingDeviceCreds =
                    cred.physicalDevice != null
                            ? Credential.find("physicalDevice.id", cred.physicalDevice.id).list()
                            : List.of();
            try {
                enforceExclusiveCategories(
                        parsedCategories, existingDeviceCreds, cred.id, reassign);
            } catch (IllegalStateException e) {
                return Response.status(Response.Status.CONFLICT)
                        .entity(Map.of(KEY_ERROR, e.getMessage()))
                        .build();
            }
            cred.categories = parsedCategories;
        }

        if (payload.label != null) cred.label = payload.label;
        if (payload.type != null) {
            try {
                cred.credentialType =
                        CredentialType.valueOf(payload.type.trim().toUpperCase(Locale.ROOT));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Invalid credential type: " + payload.type);
            }
        }
        if (payload.username != null) cred.username = payload.username;

        if (payload.port != null) {
            if (payload.port < 1 || payload.port > 65535) {
                throw new IllegalArgumentException("Port must be between 1 and 65535");
            }
            cred.port = payload.port;
        }

        if (payload.secret != null && !payload.secret.isEmpty()) {
            VaultEngine.EncryptedRecord encrypted =
                    vaultEngine.encrypt(payload.secret.getBytes(StandardCharsets.UTF_8));
            cred.encryptedPayload = encrypted.ciphertext;
            cred.noncePayload = encrypted.iv;
        }

        cred.updatedAt = Instant.now();
        cred.persist();

        auditService.recordSuccess(
                "CREDENTIAL_UPDATE",
                "CREDENTIAL",
                cred.id.toString(),
                Map.of("label", cred.label != null ? cred.label : ""),
                httpRequest);

        return Response.ok(Map.of("id", cred.id)).build();
    }

    public static Set<CredentialCategory> parseCategories(Object rawCategories) {
        if (rawCategories == null) {
            return new HashSet<>();
        }
        if (!(rawCategories instanceof Collection<?> col)) {
            throw new IllegalArgumentException("categories must be an array of category names");
        }
        Set<CredentialCategory> result = new HashSet<>();
        for (Object item : col) {
            if (item == null) {
                continue;
            }
            String name = item.toString().trim().toUpperCase(Locale.ROOT);
            if (name.isEmpty()) {
                continue;
            }
            try {
                result.add(CredentialCategory.valueOf(name));
            } catch (IllegalArgumentException e) {
                throw new IllegalArgumentException("Unknown credential category: " + item);
            }
        }
        return result;
    }

    public static void enforceExclusiveCategories(
            Set<CredentialCategory> requestedCategories,
            List<Credential> existingDeviceCredentials,
            UUID currentCredentialId,
            boolean reassign) {
        if (requestedCategories == null
                || requestedCategories.isEmpty()
                || existingDeviceCredentials == null) {
            return;
        }
        for (CredentialCategory cat : requestedCategories) {
            if (!cat.isExclusivePerDevice()) {
                continue;
            }
            for (Credential existing : existingDeviceCredentials) {
                if (existing == null
                        || (currentCredentialId != null && currentCredentialId.equals(existing.id))
                        || existing.categories == null
                        || !existing.categories.contains(cat)) {
                    continue;
                }
                if (!reassign) {
                    throw new IllegalStateException(
                            "Category "
                                    + cat.name()
                                    + " is already assigned to credential '"
                                    + existing.label
                                    + "' on this device");
                }
                existing.categories = new HashSet<>(existing.categories);
                existing.categories.remove(cat);
                existing.updatedAt = Instant.now();
            }
        }
    }

    @Inject
    public CredentialResource(VaultEngine vaultEngine, AuditService auditService) {
        this.vaultEngine = vaultEngine;
        this.auditService = auditService;
    }
}
