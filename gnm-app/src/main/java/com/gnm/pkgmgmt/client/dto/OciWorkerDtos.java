package com.gnm.pkgmgmt.client.dto;

import com.fasterxml.jackson.annotation.JsonIgnoreProperties;
import java.util.List;

/** DTOs for the {@code POST /v1/oci/check-updates} endpoint on {@code gnm-pkg-worker}. */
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
}
