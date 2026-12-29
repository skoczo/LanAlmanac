package com.gnm.pkgmgmt.client.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.time.Instant;
import java.util.List;
import java.util.Map;

/**
 * DTOs for the OCI registry, TLS inspection, and pinned HTTPS proxy endpoints on {@code
 * gnm-pkg-worker}.
 */
public final class OciWorkerDtos {

    private OciWorkerDtos() {}

    public record RegistryAuth(String username, String password) {}

    public record OciCheckUpdatesRequest(
            String imageReference,
            String currentTag,
            String currentDigest,
            String pinPolicy,
            boolean includePrereleases,
            RegistryAuth auth,
            List<String> trustedCaPems) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record OciCheckUpdatesResponse(
            String imageReference,
            boolean updateAvailable,
            String updateType,
            String currentTag,
            String currentVersion,
            String currentDigest,
            String targetTag,
            String targetVersion,
            String targetDigest,
            String ociSourceUrl,
            String error) {}

    public record TlsInspectRequest(String host, int port) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record WorkerPeerCertDto(
            String host,
            int port,
            String sha256Fingerprint,
            String subjectDn,
            String issuerDn,
            String sans,
            Instant notBefore,
            Instant notAfter,
            String pemCertificate,
            boolean trustedBySystemCa) {}

    public record HttpProxyGetRequest(
            String url, Map<String, String> headers, List<String> pinnedSha256Fingerprints) {}

    @JsonIgnoreProperties(ignoreUnknown = true)
    public record HttpProxyGetResponse(
            int statusCode, String body, WorkerPeerCertDto untrustedCertificate, String error) {}
}
