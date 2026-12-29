package com.gnm.containers.changelog;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
                        "registry.gitlab.com/myorg/app", "https://gitlab.com/myorg/app");
        assertTrue(fromGitlab.isPresent());
        assertEquals(VcsProvider.GITLAB, fromGitlab.get().provider());
        assertEquals("myorg/app", fromGitlab.get().repoSlug());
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
}
