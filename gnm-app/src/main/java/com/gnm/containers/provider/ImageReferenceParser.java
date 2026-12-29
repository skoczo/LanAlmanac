package com.gnm.containers.provider;

/**
 * Parses container image references such as {@code nginx:1.25-alpine}, {@code
 * ghcr.io/org/app:v2.1.0}, {@code registry.local:5000/team/svc:latest@sha256:abc...}, or bare
 * {@code postgres}.
 */
public final class ImageReferenceParser {

    private ImageReferenceParser() {}

    public record ParsedImage(String registryHost, String repository, String tag, String digest) {}

    public static ParsedImage parse(String imageReference) {
        if (imageReference == null || imageReference.isBlank()) {
            return new ParsedImage("docker.io", "unknown", "latest", null);
        }
        String ref = imageReference.trim();
        String digest = null;
        int atIdx = ref.indexOf('@');
        if (atIdx >= 0) {
            digest = ref.substring(atIdx + 1).trim();
            ref = ref.substring(0, atIdx);
        }

        String tag = "latest";
        int lastSlash = ref.lastIndexOf('/');
        int lastColon = ref.lastIndexOf(':');
        String repoPart = ref;
        if (lastColon > lastSlash) {
            tag = ref.substring(lastColon + 1).trim();
            if (tag.isEmpty()) {
                tag = "latest";
            }
            repoPart = ref.substring(0, lastColon);
        }

        String registryHost = "docker.io";
        String repository = repoPart;
        int firstSlash = repoPart.indexOf('/');
        if (firstSlash > 0) {
            String firstSegment = repoPart.substring(0, firstSlash);
            if (firstSegment.contains(".")
                    || firstSegment.contains(":")
                    || "localhost".equalsIgnoreCase(firstSegment)) {
                registryHost = firstSegment.toLowerCase();
            }
        }
        if ("docker.io".equals(registryHost) && !repository.contains("/")) {
            repository = "library/" + repository;
        }
        return new ParsedImage(registryHost, repository, tag, digest);
    }
}
