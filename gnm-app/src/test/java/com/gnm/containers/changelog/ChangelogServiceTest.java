package com.gnm.containers.changelog;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.containers.model.VcsProvider;
import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.junit.jupiter.api.Test;

class ChangelogServiceTest {

    @Test
    void resolvesRepositoriesFromOciLabelsAndGhcr() {
        ChangelogService service = new ChangelogService(null, new ObjectMapper());

        Optional<ChangelogService.ResolvedRepo> fromOci =
                service.resolveRepository(
                        "library/traefik", "https://github.com/traefik/traefik.git");
        assertTrue(fromOci.isPresent());
        assertEquals(VcsProvider.GITHUB, fromOci.get().provider());
        assertEquals("traefik/traefik", fromOci.get().repoSlug());

        Optional<ChangelogService.ResolvedRepo> fromGhcr =
                service.resolveRepository("ghcr.io/linuxserver/sonarr", null);
        assertTrue(fromGhcr.isPresent());
        assertEquals(VcsProvider.GITHUB, fromGhcr.get().provider());
        assertEquals("linuxserver/sonarr", fromGhcr.get().repoSlug());

        Optional<ChangelogService.ResolvedRepo> fromGitlab =
                service.resolveRepository(
                        "registry.gitlab.com/myorg/app",
                        "https://gitlab.com/myorg/subgroup/app/-/releases");
        assertTrue(fromGitlab.isPresent());
        assertEquals(VcsProvider.GITLAB, fromGitlab.get().provider());
        assertEquals("myorg/subgroup/app", fromGitlab.get().repoSlug());

        assertTrue(ChangelogService.parseRepoUrl("ftp://github.com/a/b").isEmpty());
        assertTrue(ChangelogService.parseRepoUrl("not a url").isEmpty());
        assertTrue(ChangelogService.parseRepoUrl("").isEmpty());
        assertTrue(ChangelogService.parseRepoUrl(null).isEmpty());
        assertTrue(ChangelogService.parseRepoUrl("https://github.com/onlyone").isEmpty());
        assertTrue(ChangelogService.parseRepoUrl("https://example.com/a/b").isEmpty());
        assertTrue(ChangelogService.parseRepoUrl("https://gitlab.com/onlyone").isEmpty());
        assertEquals(
                "owner/repo",
                ChangelogService.parseRepoUrl("https://www.github.com/owner/repo/")
                        .orElseThrow()
                        .repoSlug());
        assertEquals(
                "org/proj",
                ChangelogService.parseRepoUrl("https://www.gitlab.com/org/proj.git")
                        .orElseThrow()
                        .repoSlug());
        assertTrue(service.resolveRepository("ghcr.io/single", null).isEmpty());
        assertTrue(service.resolveRepository(null, null).isEmpty());
    }

    @Test
    void filtersAndFormatsIntermediateReleasesBetweenCurrentAndTarget() {
        List<ChangelogService.ReleaseEntry> releases =
                List.of(
                        new ChangelogService.ReleaseEntry(
                                "v3.1.2",
                                "v3.1.2",
                                "Old release",
                                "https://gh/r/3.1.2",
                                Instant.now()),
                        new ChangelogService.ReleaseEntry(
                                "v3.1.3",
                                "v3.1.3",
                                "- Fixed TLS handshake bug",
                                "https://gh/r/3.1.3",
                                Instant.now()),
                        new ChangelogService.ReleaseEntry(
                                "v3.2.0",
                                "v3.2.0",
                                "- Added HTTP/3 support",
                                "https://gh/r/3.2.0",
                                Instant.now()),
                        new ChangelogService.ReleaseEntry(
                                "v3.3.0",
                                "v3.3.0",
                                "- Too new",
                                "https://gh/r/3.3.0",
                                Instant.now()));

        List<ChangelogService.ReleaseEntry> filtered =
                ChangelogService.filterReleasesBetween(releases, "3.1.2", "3.2.0");
        assertEquals(2, filtered.size());
        assertEquals("v3.2.0", filtered.get(0).tagName());
        assertEquals("v3.1.3", filtered.get(1).tagName());

        String md = ChangelogService.formatReleasesMarkdown(filtered);
        assertTrue(md.contains("### v3.2.0"));
        assertTrue(md.contains("Added HTTP/3 support"));
        assertTrue(md.contains("### v3.1.3"));
        assertTrue(md.contains("Fixed TLS handshake bug"));
    }

    @Test
    void parsesGithubAndGitlabReleasePayloadsAndBuildsCompareUrls() {
        ChangelogService service = new ChangelogService(null, new ObjectMapper());

        String githubJson =
                """
                [
                  {"tag_name":"v1.2.0","name":"Release 1.2.0","body":"Added feature X","html_url":"https://github.com/o/r/releases/tag/v1.2.0","published_at":"2026-01-01T00:00:00Z","draft":false},
                  {"tag_name":"v1.3.0","name":"Draft","body":"WIP","draft":true}
                ]
                """;
        List<ChangelogService.ReleaseEntry> ghEntries =
                service.parseReleasesResponse(VcsProvider.GITHUB, githubJson);
        assertEquals(1, ghEntries.size());
        assertEquals("v1.2.0", ghEntries.get(0).tagName());
        assertEquals("Added feature X", ghEntries.get(0).bodyMarkdown());

        String gitlabJson =
                """
                [
                  {"tag_name":"v2.0.0","name":"v2.0.0","description":"Fixed bug Y","released_at":"2026-02-01T00:00:00Z","_links":{"self":"https://gitlab.com/o/r/-/releases/v2.0.0"}}
                ]
                """;
        List<ChangelogService.ReleaseEntry> glEntries =
                service.parseReleasesResponse(VcsProvider.GITLAB, gitlabJson);
        assertEquals(1, glEntries.size());
        assertEquals("v2.0.0", glEntries.get(0).tagName());
        assertEquals("Fixed bug Y", glEntries.get(0).bodyMarkdown());

        ChangelogService.ResolvedRepo ghRepo =
                new ChangelogService.ResolvedRepo(
                        VcsProvider.GITHUB, "o/r", "https://github.com/o/r");
        assertEquals(
                "https://github.com/o/r/compare/1.0.0...1.2.0",
                ChangelogService.buildCompareUrl(ghRepo, "1.0.0", "1.2.0"));
        assertEquals(
                "https://github.com/o/r/releases",
                ChangelogService.buildCompareUrl(ghRepo, null, null));

        ChangelogService.ResolvedRepo glRepo =
                new ChangelogService.ResolvedRepo(
                        VcsProvider.GITLAB, "o/r", "https://gitlab.com/o/r");
        assertEquals(
                "https://gitlab.com/o/r/-/compare/1.0.0...2.0.0",
                ChangelogService.buildCompareUrl(glRepo, "1.0.0", "2.0.0"));
        assertEquals(
                "https://gitlab.com/o/r/-/releases",
                ChangelogService.buildCompareUrl(glRepo, "1.0.0", "1.0.0"));

        // Stubbed fetchChangelog
        ChangelogService stubbed =
                new ChangelogService(null, new ObjectMapper()) {
                    @Override
                    protected List<ReleaseEntry> loadOrFetchReleases(ResolvedRepo repo) {
                        return ghEntries;
                    }
                };
        ChangelogService.ChangelogResult result =
                stubbed.fetchChangelog("ghcr.io/o/r", null, "1.1.0", "1.2.0");
        assertEquals("https://github.com/o/r", result.repoUrl());
        assertEquals("https://github.com/o/r/releases/tag/v1.2.0", result.changelogUrl());
        assertTrue(result.releaseNotesMarkdown().contains("Added feature X"));

        ChangelogService.ChangelogResult empty =
                stubbed.fetchChangelog("library/unknown", null, "1.0.0", "1.1.0");
        assertNull(empty.repoUrl());

        // Exercise persistCache + empty releases fallback
        ChangelogService emptyStub =
                new ChangelogService(null, new ObjectMapper()) {
                    @Override
                    protected List<ReleaseEntry> fetchRemoteReleases(ResolvedRepo repo) {
                        return ghEntries;
                    }
                };
        ChangelogService.ChangelogResult viaFetch =
                emptyStub.fetchChangelog("ghcr.io/o/r", null, "1.1.0", "1.2.0");
        assertEquals("https://github.com/o/r", viaFetch.repoUrl());

        // Edge cases: empty/null releases, non-semver tags, null cur/tgt, blank body/name/url
        assertTrue(ChangelogService.filterReleasesBetween(null, "1.0.0", "2.0.0").isEmpty());
        assertTrue(ChangelogService.filterReleasesBetween(List.of(), "1.0.0", "2.0.0").isEmpty());
        List<ChangelogService.ReleaseEntry> edgeReleases =
                List.of(
                        new ChangelogService.ReleaseEntry("not-semver", "", "", null, null),
                        new ChangelogService.ReleaseEntry("v1.2.0", "", "", null, Instant.now()),
                        new ChangelogService.ReleaseEntry(
                                "v1.1", "v1.1", "Notes", "https://u", null));
        assertEquals(1, ChangelogService.filterReleasesBetween(edgeReleases, null, "1.2.0").size());
        assertEquals(2, ChangelogService.filterReleasesBetween(edgeReleases, "1.0.0", null).size());
        String edgeMd = ChangelogService.formatReleasesMarkdown(edgeReleases);
        assertTrue(edgeMd.contains("_No release notes provided._"));
        assertTrue(service.parseReleasesResponse(VcsProvider.GITHUB, "{}").isEmpty());
        assertTrue(service.parseReleasesResponse(VcsProvider.GITHUB, "bad-json").isEmpty());
        assertTrue(
                service.parseReleasesResponse(VcsProvider.GITHUB, "[{\"tag_name\":\"\"}]")
                        .isEmpty());
        assertTrue(
                service.parseReleasesResponse(VcsProvider.GITLAB, "[{\"tag_name\":\"\"}]")
                        .isEmpty());

        ChangelogService noMatchStub =
                new ChangelogService(null, new ObjectMapper()) {
                    @Override
                    protected List<ReleaseEntry> loadOrFetchReleases(ResolvedRepo repo) {
                        return List.of();
                    }
                };
        ChangelogService.ChangelogResult fallback =
                noMatchStub.fetchChangelog("ghcr.io/o/r", null, "1.0.0", "2.0.0");
        assertNull(fallback.releaseNotesMarkdown());
        assertEquals("https://github.com/o/r/compare/1.0.0...2.0.0", fallback.changelogUrl());
    }
}
