package com.gnm.ports;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class DeterministicSeamsTest {

    @Inject Clock clock;
    @Inject ProcessRunner processRunner;
    @Inject VaultStorage vaultStorage;
    @Inject ApplicationRestarter applicationRestarter;

    @Test
    void coreDeterministicSeamBeansAreInjectable() {
        assertNotNull(clock, "java.time.Clock CDI bean must be injectable");
        assertNotNull(processRunner, "ProcessRunner CDI bean must be injectable");
        assertNotNull(vaultStorage, "VaultStorage CDI bean must be injectable");
        assertNotNull(applicationRestarter, "ApplicationRestarter CDI bean must be injectable");
    }

    @Test
    void processRunnerCapturesOutputAndEnforcesTimeout() throws Exception {
        ProcessRunner.ProcessResult ok =
                processRunner.run(
                        new ProcessRunner.ProcessRequest(
                                List.of("/bin/sh", "-c", "echo gnm-ok"),
                                Map.of(),
                                Duration.ofSeconds(5),
                                null,
                                false));
        assertEquals(0, ok.exitCode());
        assertFalse(ok.timedOut());
        assertEquals("gnm-ok", ok.stdout().trim());

        ProcessRunner.ProcessResult timedOut =
                processRunner.run(
                        new ProcessRunner.ProcessRequest(
                                List.of("/bin/sh", "-c", "sleep 5"),
                                Map.of(),
                                Duration.ofMillis(150),
                                null,
                                true));
        assertTrue(timedOut.timedOut(), "Slow command must be aborted on timeout");
    }

    @Test
    void vaultStorageWritesOwnerOnlyFilesAndDirectoriesAtomically(@TempDir Path tempRoot)
            throws IOException {
        Path nestedDir = tempRoot.resolve("secure-keys");
        Path target = nestedDir.resolve(".vault_master");
        byte[] content = "top-secret-key-blob".getBytes(StandardCharsets.UTF_8);

        vaultStorage.writeSecure(target, content);

        assertTrue(vaultStorage.exists(target));
        assertEquals("top-secret-key-blob", new String(vaultStorage.readAllBytes(target)));

        Set<PosixFilePermission> dirPerms = Files.getPosixFilePermissions(nestedDir);
        assertFalse(dirPerms.contains(PosixFilePermission.GROUP_READ));
        assertFalse(dirPerms.contains(PosixFilePermission.OTHERS_READ));
        assertFalse(dirPerms.contains(PosixFilePermission.GROUP_EXECUTE));

        Set<PosixFilePermission> filePerms = Files.getPosixFilePermissions(target);
        assertFalse(filePerms.contains(PosixFilePermission.GROUP_READ));
        assertFalse(filePerms.contains(PosixFilePermission.OTHERS_READ));
        assertFalse(filePerms.contains(PosixFilePermission.GROUP_WRITE));
    }

    @Test
    void productionSourcesContainNoLaunchModeTestBranches() throws IOException {
        Path srcMain = Path.of("src/main/java");
        if (!Files.exists(srcMain)) {
            srcMain = Path.of("gnm-app/src/main/java");
        }
        try (Stream<Path> walk = Files.walk(srcMain)) {
            List<String> offending =
                    walk.filter(p -> p.toString().endsWith(".java"))
                            .filter(
                                    p -> {
                                        try {
                                            return Files.readString(p).contains("LaunchMode.TEST");
                                        } catch (IOException e) {
                                            return false;
                                        }
                                    })
                            .map(Path::toString)
                            .toList();
            assertTrue(
                    offending.isEmpty(),
                    "Production code must use config/ports instead of LaunchMode.TEST: "
                            + offending);
        }
    }
}
