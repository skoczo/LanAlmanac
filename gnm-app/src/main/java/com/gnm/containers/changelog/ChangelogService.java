package com.gnm.containers.changelog;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.containers.model.ContainerImageRepoOverride;
import com.gnm.containers.model.ContainerRegistryCredential;
import com.gnm.containers.model.ContainerReleaseNotesCache;
import com.gnm.containers.model.VcsProvider;
import com.gnm.service.VaultEngine;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Locale;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Resolves upstream GitHub/GitLab repositories for container images and fetches/caches structured
 * release notes between {@code currentVersion} and {@code targetVersion}.
 */
@ApplicationScoped
public class ChangelogService {

    private static final Duration CACHE_TTL = Duration.ofHours(6);
    private static final Pattern SIMPLE_SEMVER =
            Pattern.compile("^v?(\\d+)\\.(\\d+)(?:\\.(\\d+))?");

    private final VaultEngine vaultEngine;
    private final ObjectMapper objectMapper;
    private final HttpClient httpClient;

    @Inject
    public ChangelogService(VaultEngine vaultEngine, ObjectMapper objectMapper) {
        this.vaultEngine = vaultEngine;
        this.objectMapper = objectMapper;
        this.httpClient = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(10)).build();
    }

    public record ResolvedRepo(VcsProvider provider, String repoSlug, String repoUrl) {}

    public record ChangelogResult(
            String repoUrl, String changelogUrl, String releaseNotesMarkdown) {
        public static ChangelogResult empty() {
            return new ChangelogResult(null, null, null);
        }
    }

    public record ReleaseEntry(
            String tagName,
            String releaseName,
            String bodyMarkdown,
            String htmlUrl,
            Instant publishedAt) {}

    public Optional<ResolvedRepo> resolveRepository(String imageRepository, String ociSourceUrl) {
        if (imageRepository != null && !imageRepository.isBlank()) {
            try {
                ContainerImageRepoOverride override =
                        ContainerImageRepoOverride.find("imageRepository", imageRepository.trim())
                                .firstResult();
                if (override != null && override.repoUrl != null) {
                    Optional<ResolvedRepo> parsed = parseRepoUrl(override.repoUrl);
                    if (parsed.isPresent()) {
                        return parsed;
                    }
                }
            } catch (Exception ignored) {
                // Allow pure unit testing without active DB
            }
        }

        if (ociSourceUrl != null && !ociSourceUrl.isBlank()) {
            Optional<ResolvedRepo> fromOci = parseRepoUrl(ociSourceUrl);
            if (fromOci.isPresent()) {
                return fromOci;
            }
        }

        if (imageRepository != null) {
            String lower = imageRepository.trim().toLowerCase(Locale.ROOT);
            if (lower.startsWith("ghcr.io/")) {
                String rest = imageRepository.trim().substring("ghcr.io/".length());
                String[] parts = rest.split("/");
                if (parts.length >= 2) {
                    String slug = parts[0] + "/" + parts[1];
                    return Optional.of(
                            new ResolvedRepo(
                                    VcsProvider.GITHUB, slug, "https://github.com/" + slug));
                }
            }
        }
        return Optional.empty();
    }

    public static Optional<ResolvedRepo> parseRepoUrl(String url) {
        if (url == null || url.isBlank()) {
            return Optional.empty();
        }
        try {
            URI uri = URI.create(url.trim());
            String scheme = uri.getScheme();
            if (!"http".equalsIgnoreCase(scheme) && !"https".equalsIgnoreCase(scheme)) {
                return Optional.empty();
            }
            String host = uri.getHost();
            String path = uri.getPath();
            if (host == null || path == null || path.isBlank()) {
                return Optional.empty();
            }
            String lowerHost = host.toLowerCase(Locale.ROOT);
            String cleanPath = stripLeadingAndTrailingSlashes(path);
            if (cleanPath.endsWith(".git")) {
                cleanPath = cleanPath.substring(0, cleanPath.length() - 4);
            }
            if ("github.com".equals(lowerHost) || "www.github.com".equals(lowerHost)) {
                String[] parts = cleanPath.split("/");
                if (parts.length >= 2 && !parts[0].isBlank() && !parts[1].isBlank()) {
                    String slug = parts[0] + "/" + parts[1];
                    return Optional.of(
                            new ResolvedRepo(
                                    VcsProvider.GITHUB, slug, "https://github.com/" + slug));
                }
            } else if ("gitlab.com".equals(lowerHost) || "www.gitlab.com".equals(lowerHost)) {
                int dashIdx = cleanPath.indexOf("/-/");
                if (dashIdx > 0) {
                    cleanPath = cleanPath.substring(0, dashIdx);
                }
                cleanPath = stripLeadingAndTrailingSlashes(cleanPath);
                if (cleanPath.contains("/")) {
                    return Optional.of(
                            new ResolvedRepo(
                                    VcsProvider.GITLAB,
                                    cleanPath,
                                    "https://gitlab.com/" + cleanPath));
                }
            }
            return Optional.empty();
        } catch (IllegalArgumentException e) {
            return Optional.empty();
        }
    }

    private static String stripLeadingAndTrailingSlashes(String value) {
        int start = 0;
        int end = value.length();
        while (start < end && value.charAt(start) == '/') {
            start++;
        }
        while (end > start && value.charAt(end - 1) == '/') {
            end--;
        }
        return value.substring(start, end);
    }

    public ChangelogResult fetchChangelog(
            String imageRepository,
            String ociSourceUrl,
            String currentVersion,
            String targetVersion) {
        Optional<ResolvedRepo> resolvedOpt = resolveRepository(imageRepository, ociSourceUrl);
        if (resolvedOpt.isEmpty()) {
            return ChangelogResult.empty();
        }
        ResolvedRepo repo = resolvedOpt.get();
        String compareUrl = buildCompareUrl(repo, currentVersion, targetVersion);

        List<ReleaseEntry> releases = loadOrFetchReleases(repo);
        List<ReleaseEntry> matching =
                filterReleasesBetween(releases, currentVersion, targetVersion);
        if (matching.isEmpty()) {
            return new ChangelogResult(repo.repoUrl(), compareUrl, null);
        }

        String markdown = formatReleasesMarkdown(matching);
        String bestUrl =
                matching.size() == 1 && matching.getFirst().htmlUrl() != null
                        ? matching.getFirst().htmlUrl()
                        : compareUrl;
        return new ChangelogResult(repo.repoUrl(), bestUrl, markdown);
    }

    static List<ReleaseEntry> filterReleasesBetween(
            List<ReleaseEntry> releases, String currentVersion, String targetVersion) {
        int[] cur = parseSimpleSemver(currentVersion);
        int[] tgt = parseSimpleSemver(targetVersion);
        if (releases == null || releases.isEmpty()) {
            return List.of();
        }
        List<ReleaseEntry> matched = new ArrayList<>();
        for (ReleaseEntry r : releases) {
            int[] v = parseSimpleSemver(r.tagName());
            if (v == null) {
                continue;
            }
            if (tgt != null && compareSemver(v, tgt) > 0) {
                continue;
            }
            if (cur != null && compareSemver(v, cur) <= 0) {
                continue;
            }
            if (cur == null && tgt != null && compareSemver(v, tgt) != 0) {
                continue;
            }
            matched.add(r);
        }
        matched.sort(
                (a, b) -> {
                    int[] va = parseSimpleSemver(a.tagName());
                    int[] vb = parseSimpleSemver(b.tagName());
                    if (va != null && vb != null) {
                        return compareSemver(vb, va); // newest first
                    }
                    return Comparator.nullsLast(Comparator.<Instant>reverseOrder())
                            .compare(a.publishedAt(), b.publishedAt());
                });
        return matched;
    }

    static String formatReleasesMarkdown(List<ReleaseEntry> entries) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < entries.size(); i++) {
            ReleaseEntry e = entries.get(i);
            if (i > 0) {
                sb.append("\n\n---\n\n");
            }
            String title =
                    e.releaseName() != null && !e.releaseName().isBlank()
                            ? e.releaseName()
                            : e.tagName();
            sb.append("### ").append(title);
            if (e.htmlUrl() != null && !e.htmlUrl().isBlank()) {
                sb.append(" ([").append(e.tagName()).append("](").append(e.htmlUrl()).append("))");
            }
            sb.append("\n\n");
            if (e.bodyMarkdown() != null && !e.bodyMarkdown().isBlank()) {
                sb.append(e.bodyMarkdown().trim());
            } else {
                sb.append("_No release notes provided._");
            }
        }
        return sb.toString();
    }

    static String buildCompareUrl(ResolvedRepo repo, String currentVersion, String targetVersion) {
        if (currentVersion != null
                && !currentVersion.isBlank()
                && targetVersion != null
                && !targetVersion.isBlank()
                && !currentVersion.equals(targetVersion)) {
            if (repo.provider() == VcsProvider.GITHUB) {
                return repo.repoUrl() + "/compare/" + currentVersion + "..." + targetVersion;
            }
            return repo.repoUrl() + "/-/compare/" + currentVersion + "..." + targetVersion;
        }
        return repo.provider() == VcsProvider.GITHUB
                ? repo.repoUrl() + "/releases"
                : repo.repoUrl() + "/-/releases";
    }

    protected List<ReleaseEntry> loadOrFetchReleases(ResolvedRepo repo) {
        try {
            List<ContainerReleaseNotesCache> cached =
                    ContainerReleaseNotesCache.list(
                            "vcsProvider = ?1 and repoSlug = ?2", repo.provider(), repo.repoSlug());
            Instant freshThreshold = Instant.now().minus(CACHE_TTL);
            if (!cached.isEmpty()
                    && cached.stream().anyMatch(c -> c.fetchedAt.isAfter(freshThreshold))) {
                return cached.stream()
                        .map(
                                c ->
                                        new ReleaseEntry(
                                                c.tagName,
                                                c.releaseName,
                                                c.bodyMarkdown,
                                                c.htmlUrl,
                                                c.publishedAt))
                        .toList();
            }
        } catch (Exception ignored) {
            // Fall through to remote fetch
        }

        List<ReleaseEntry> fetched = fetchRemoteReleases(repo);
        if (!fetched.isEmpty()) {
            persistCache(repo, fetched);
        }
        return fetched;
    }

    protected List<ReleaseEntry> fetchRemoteReleases(ResolvedRepo repo) {
        String apiUrl =
                repo.provider() == VcsProvider.GITHUB
                        ? "https://api.github.com/repos/"
                                + repo.repoSlug()
                                + "/releases?per_page=30"
                        : "https://gitlab.com/api/v4/projects/"
                                + URLEncoder.encode(repo.repoSlug(), StandardCharsets.UTF_8)
                                + "/releases?per_page=30";

        byte[] tokenBytes = loadVcsToken(repo.provider());
        try {
            HttpRequest.Builder req =
                    HttpRequest.newBuilder()
                            .uri(URI.create(apiUrl))
                            .timeout(Duration.ofSeconds(15))
                            .header("Accept", "application/json")
                            .header("User-Agent", "GreatNetworkManager-ContainerUpdates")
                            .GET();
            if (tokenBytes != null && tokenBytes.length > 0) {
                String token = new String(tokenBytes, StandardCharsets.UTF_8);
                if (repo.provider() == VcsProvider.GITHUB) {
                    req.header("Authorization", "Bearer " + token);
                } else {
                    req.header("PRIVATE-TOKEN", token);
                }
            }
            HttpResponse<String> resp =
                    httpClient.send(req.build(), HttpResponse.BodyHandlers.ofString());
            if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
                return List.of();
            }
            return parseReleasesResponse(repo.provider(), resp.body());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return List.of();
        } catch (Exception e) {
            return List.of();
        } finally {
            if (tokenBytes != null) {
                Arrays.fill(tokenBytes, (byte) 0);
            }
        }
    }

    List<ReleaseEntry> parseReleasesResponse(VcsProvider provider, String json) {
        try {
            JsonNode root = objectMapper.readTree(json);
            if (!root.isArray()) {
                return List.of();
            }
            List<ReleaseEntry> entries = new ArrayList<>();
            for (JsonNode node : root) {
                if (provider == VcsProvider.GITHUB) {
                    if (node.path("draft").asBoolean(false)) {
                        continue;
                    }
                    String tag = node.path("tag_name").asText("");
                    if (tag.isBlank()) {
                        continue;
                    }
                    String name = node.path("name").asText(tag);
                    String body = node.path("body").asText("");
                    String htmlUrl = node.path("html_url").asText(null);
                    Instant publishedAt = parseInstant(node.path("published_at").asText(null));
                    entries.add(new ReleaseEntry(tag, name, body, htmlUrl, publishedAt));
                } else {
                    String tag = node.path("tag_name").asText("");
                    if (tag.isBlank()) {
                        continue;
                    }
                    String name = node.path("name").asText(tag);
                    String body = node.path("description").asText("");
                    String htmlUrl = node.path("_links").path("self").asText(null);
                    Instant publishedAt = parseInstant(node.path("released_at").asText(null));
                    entries.add(new ReleaseEntry(tag, name, body, htmlUrl, publishedAt));
                }
            }
            return entries;
        } catch (Exception e) {
            return List.of();
        }
    }

    @Transactional
    void persistCache(ResolvedRepo repo, List<ReleaseEntry> entries) {
        try {
            Instant now = Instant.now();
            for (ReleaseEntry entry : entries) {
                ContainerReleaseNotesCache existing =
                        ContainerReleaseNotesCache.find(
                                        "vcsProvider = ?1 and repoSlug = ?2 and tagName = ?3",
                                        repo.provider(),
                                        repo.repoSlug(),
                                        entry.tagName())
                                .firstResult();
                if (existing == null) {
                    existing = new ContainerReleaseNotesCache();
                    existing.vcsProvider = repo.provider();
                    existing.repoSlug = repo.repoSlug();
                    existing.tagName = entry.tagName();
                }
                existing.releaseName = entry.releaseName();
                existing.bodyMarkdown = entry.bodyMarkdown();
                existing.htmlUrl = entry.htmlUrl();
                existing.publishedAt = entry.publishedAt();
                existing.fetchedAt = now;
                existing.persist();
            }
        } catch (Exception ignored) {
            // Cache failure must never fail update checks
        }
    }

    private byte[] loadVcsToken(VcsProvider provider) {
        if (vaultEngine == null || !vaultEngine.isUnsealed()) {
            return null;
        }
        String host = provider == VcsProvider.GITHUB ? "github.com" : "gitlab.com";
        try {
            ContainerRegistryCredential cred =
                    ContainerRegistryCredential.find("registryHost = ?1 and enabled = true", host)
                            .firstResult();
            if (cred == null || cred.encryptedSecret == null || cred.secretNonce == null) {
                return null;
            }
            return vaultEngine.decrypt(cred.encryptedSecret, cred.secretNonce);
        } catch (Exception e) {
            return null;
        }
    }

    private static int[] parseSimpleSemver(String raw) {
        if (raw == null || raw.isBlank()) {
            return null;
        }
        Matcher m = SIMPLE_SEMVER.matcher(raw.trim());
        if (!m.find()) {
            return null;
        }
        int major = Integer.parseInt(m.group(1));
        int minor = Integer.parseInt(m.group(2));
        int patch = m.group(3) != null ? Integer.parseInt(m.group(3)) : 0;
        return new int[] {major, minor, patch};
    }

    private static int compareSemver(int[] a, int[] b) {
        for (int i = 0; i < 3; i++) {
            if (a[i] != b[i]) {
                return Integer.compare(a[i], b[i]);
            }
        }
        return 0;
    }

    private static Instant parseInstant(String iso) {
        if (iso == null || iso.isBlank()) {
            return null;
        }
        try {
            return Instant.parse(iso);
        } catch (Exception e) {
            return null;
        }
    }
}
