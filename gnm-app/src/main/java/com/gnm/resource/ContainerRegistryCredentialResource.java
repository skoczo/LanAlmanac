package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.containers.model.ContainerRegistryCredential;
import com.gnm.service.VaultEngine;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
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
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.UUID;

@Path("/api/containers/registries")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed("gnm-admin")
public class ContainerRegistryCredentialResource {

    private final VaultEngine vaultEngine;
    private final AuditService auditService;

    @Context HttpServerRequest httpRequest;

    @Inject
    public ContainerRegistryCredentialResource(VaultEngine vaultEngine, AuditService auditService) {
        this.vaultEngine = vaultEngine;
        this.auditService = auditService;
    }

    public record RegistryCredentialDto(
            UUID id,
            String registryHost,
            String username,
            boolean enabled,
            Instant createdAt,
            Instant updatedAt) {
        public static RegistryCredentialDto from(ContainerRegistryCredential entity) {
            return new RegistryCredentialDto(
                    entity.id,
                    entity.registryHost,
                    entity.username,
                    entity.enabled,
                    entity.createdAt,
                    entity.updatedAt);
        }
    }

    public record UpsertRegistryCredentialRequest(
            String registryHost, String username, String passwordOrToken, Boolean enabled) {}

    @GET
    public List<RegistryCredentialDto> list() {
        return ContainerRegistryCredential.<ContainerRegistryCredential>list(
                        "order by registryHost asc")
                .stream()
                .map(RegistryCredentialDto::from)
                .toList();
    }

    @POST
    @Transactional
    public Response upsert(UpsertRegistryCredentialRequest req) {
        if (req == null
                || req.registryHost() == null
                || req.registryHost().isBlank()
                || req.passwordOrToken() == null
                || req.passwordOrToken().isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "registryHost and passwordOrToken are required"))
                    .build();
        }
        String normalizedHost = req.registryHost().trim().toLowerCase(Locale.ROOT);
        ContainerRegistryCredential cred =
                ContainerRegistryCredential.find("registryHost", normalizedHost).firstResult();
        boolean created = cred == null;
        if (created) {
            cred = new ContainerRegistryCredential();
            cred.registryHost = normalizedHost;
            cred.createdAt = Instant.now();
        }
        cred.username = req.username() != null ? req.username().trim() : null;
        cred.enabled = req.enabled() == null || req.enabled();

        byte[] plaintext = req.passwordOrToken().getBytes(StandardCharsets.UTF_8);
        try {
            VaultEngine.EncryptedRecord encrypted = vaultEngine.encrypt(plaintext);
            cred.encryptedSecret = encrypted.ciphertext;
            cred.secretNonce = encrypted.iv;
        } finally {
            Arrays.fill(plaintext, (byte) 0);
        }
        cred.updatedAt = Instant.now();
        cred.persist();

        auditService.recordSuccess(
                created ? "REGISTRY_CREDENTIAL_CREATED" : "REGISTRY_CREDENTIAL_UPDATED",
                "CONTAINER_REGISTRY_CREDENTIAL",
                cred.id.toString(),
                Map.of("registryHost", cred.registryHost),
                httpRequest);

        return Response.status(created ? Response.Status.CREATED : Response.Status.OK)
                .entity(RegistryCredentialDto.from(cred))
                .build();
    }

    @DELETE
    @Path("/{id}")
    @Transactional
    public Response delete(@PathParam("id") UUID id) {
        boolean deleted = ContainerRegistryCredential.deleteById(id);
        if (!deleted) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Registry credential not found"))
                    .build();
        }
        auditService.recordSuccess(
                "REGISTRY_CREDENTIAL_DELETED",
                "CONTAINER_REGISTRY_CREDENTIAL",
                id.toString(),
                Map.of("credentialId", id.toString()),
                httpRequest);
        return Response.noContent().build();
    }
}
