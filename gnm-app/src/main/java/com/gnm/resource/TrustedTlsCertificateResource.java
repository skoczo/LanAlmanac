package com.gnm.resource;

import com.gnm.audit.AuditService;
import com.gnm.containers.model.TrustedTlsCertificate;
import com.gnm.containers.tls.TlsTrustService;
import io.quarkus.security.identity.SecurityIdentity;
import io.smallrye.common.annotation.RunOnVirtualThread;
import io.vertx.core.http.HttpServerRequest;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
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
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@Path("/api/tls/trusted-certs")
@Produces(MediaType.APPLICATION_JSON)
@Consumes(MediaType.APPLICATION_JSON)
@RolesAllowed("gnm-admin")
public class TrustedTlsCertificateResource {

    private final TlsTrustService tlsTrustService;
    private final AuditService auditService;
    private final SecurityIdentity securityIdentity;

    @Context HttpServerRequest httpRequest;

    @Inject
    public TrustedTlsCertificateResource(
            TlsTrustService tlsTrustService,
            AuditService auditService,
            SecurityIdentity securityIdentity) {
        this.tlsTrustService = tlsTrustService;
        this.auditService = auditService;
        this.securityIdentity = securityIdentity;
    }

    public record TrustedTlsCertDto(
            UUID id,
            String host,
            int port,
            String sha256Fingerprint,
            String subjectDn,
            String issuerDn,
            String sans,
            Instant notBefore,
            Instant notAfter,
            String trustedBy,
            Instant trustedAt) {
        public static TrustedTlsCertDto from(TrustedTlsCertificate entity) {
            return new TrustedTlsCertDto(
                    entity.id,
                    entity.host,
                    entity.port,
                    entity.sha256Fingerprint,
                    entity.subjectDn,
                    entity.issuerDn,
                    entity.sans,
                    entity.notBefore,
                    entity.notAfter,
                    entity.trustedBy,
                    entity.trustedAt);
        }
    }

    public record InspectTlsRequest(String url, String host, Integer port) {}

    public record TrustTlsRequest(
            String url, String host, Integer port, String expectedSha256Fingerprint) {}

    @GET
    public List<TrustedTlsCertDto> list() {
        return tlsTrustService.listAll().stream().map(TrustedTlsCertDto::from).toList();
    }

    @POST
    @Path("/inspect")
    @RunOnVirtualThread
    public Response inspect(InspectTlsRequest request) {
        if (request == null) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "Request body is required"))
                    .build();
        }
        try {
            String target =
                    request.url() != null && !request.url().isBlank()
                            ? request.url()
                            : request.host();
            TlsTrustService.HostPort hp = TlsTrustService.parseHostPort(target, request.port());
            TlsTrustService.PeerCertificateInfo info =
                    tlsTrustService.inspectPeerCertificate(hp.host(), hp.port());
            return Response.ok(info).build();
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

    @POST
    @RunOnVirtualThread
    public Response trust(TrustTlsRequest request) {
        if (request == null
                || request.expectedSha256Fingerprint() == null
                || request.expectedSha256Fingerprint().isBlank()) {
            return Response.status(Response.Status.BAD_REQUEST)
                    .entity(Map.of("error", "expectedSha256Fingerprint is required"))
                    .build();
        }
        try {
            String target =
                    request.url() != null && !request.url().isBlank()
                            ? request.url()
                            : request.host();
            TlsTrustService.HostPort hp = TlsTrustService.parseHostPort(target, request.port());
            String actor =
                    securityIdentity != null && securityIdentity.getPrincipal() != null
                            ? securityIdentity.getPrincipal().getName()
                            : "admin";
            TrustedTlsCertificate saved =
                    tlsTrustService.trustCertificate(
                            hp.host(), hp.port(), request.expectedSha256Fingerprint(), actor);
            auditService.recordSuccess(
                    "TLS_CERT_TRUSTED",
                    "TRUSTED_TLS_CERTIFICATE",
                    saved.id != null ? saved.id.toString() : hp.host() + ":" + hp.port(),
                    Map.of(
                            "host",
                            saved.host,
                            "port",
                            saved.port,
                            "sha256Fingerprint",
                            saved.sha256Fingerprint),
                    httpRequest);
            return Response.status(Response.Status.CREATED)
                    .entity(TrustedTlsCertDto.from(saved))
                    .build();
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

    @DELETE
    @Path("/{id}")
    public Response revoke(@PathParam("id") UUID id) {
        boolean deleted = tlsTrustService.revokeCertificate(id);
        if (!deleted) {
            return Response.status(Response.Status.NOT_FOUND)
                    .entity(Map.of("error", "Trusted certificate not found"))
                    .build();
        }
        auditService.recordSuccess(
                "TLS_CERT_REVOKED",
                "TRUSTED_TLS_CERTIFICATE",
                id.toString(),
                Map.of("certificateId", id.toString()),
                httpRequest);
        return Response.noContent().build();
    }
}
