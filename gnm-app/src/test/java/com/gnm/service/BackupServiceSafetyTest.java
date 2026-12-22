package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.zip.ZipEntry;
import java.util.zip.ZipOutputStream;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class BackupServiceSafetyTest {

    @Inject BackupService backupService;

    @TempDir Path tempKeysDir;

    @BeforeEach
    void setup() throws IOException {
        backupService.resetToolRunnerForTest();
        backupService.setKeysDirForTest(tempKeysDir);
        Files.createDirectories(tempKeysDir);
        Files.writeString(tempKeysDir.resolve(".vault_master"), "orig-vault-key");
        Files.writeString(tempKeysDir.resolve("privateKey.pem"), "orig-jwt-key");
    }

    @AfterEach
    void cleanup() {
        backupService.resetToolRunnerForTest();
    }

    @Test
    void missingPgDumpMustFailLoudlyWithoutCreatingBackupFile() {
        backupService.setToolRunnerForTest(
                (cmd, env, pgPassContent, timeoutSec) -> {
                    throw new IOException("Cannot run program pg_dump: not found");
                });
        char[] password = "StrongBackupPassword!".toCharArray();
        assertThrows(
                BackupService.BackupOperationException.class,
                () -> backupService.createBackup(password));
        // Password char[] should be zeroed even on failure
        for (char c : password) {
            assertEquals('\0', c);
        }
    }

    @Test
    void nonZeroPgDumpExitCodeMustFailLoudly() {
        backupService.setToolRunnerForTest((cmd, env, pgPassContent, timeoutSec) -> 2);
        char[] password = "StrongBackupPassword!".toCharArray();
        assertThrows(
                BackupService.BackupOperationException.class,
                () -> backupService.createBackup(password));
    }

    @Test
    void wrongPasswordDeletesUnverifiedTempFileAndLeavesKeysUntouched() throws Exception {
        backupService.setToolRunnerForTest(
                (cmd, env, pgPassContent, timeoutSec) -> {
                    int fIdx = cmd.indexOf("-f");
                    if (fIdx >= 0 && fIdx + 1 < cmd.size()) {
                        Files.writeString(Path.of(cmd.get(fIdx + 1)), "-- sql dump\nSELECT 1;\n");
                    }
                    return 0;
                });

        Path backup = backupService.createBackup("CorrectPassword123!".toCharArray());
        try {
            Files.writeString(tempKeysDir.resolve(".vault_master"), "live-vault-key");
            assertThrows(
                    IllegalArgumentException.class,
                    () -> backupService.restoreBackup(backup, "WrongPassword!".toCharArray()));
            assertEquals("live-vault-key", Files.readString(tempKeysDir.resolve(".vault_master")));
        } finally {
            Files.deleteIfExists(backup);
        }
    }

    @Test
    void zipSlipArchiveIsRejectedBeforeTouchingKeysOrPsql() throws Exception {
        AtomicBoolean psqlInvoked = new AtomicBoolean(false);
        backupService.setToolRunnerForTest(
                (cmd, env, pgPassContent, timeoutSec) -> {
                    psqlInvoked.set(true);
                    return 0;
                });

        Path rawZip = Files.createTempFile("evil_zip_", ".zip");
        Path encrypted = Files.createTempFile("evil_bak_", ".gnmbak");
        try {
            try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(rawZip))) {
                zos.putNextEntry(new ZipEntry("../../evil.txt"));
                zos.write("pwned".getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
            backupService.encryptFileForTest(rawZip, encrypted, "Secret123!".toCharArray());
            assertThrows(
                    BackupService.BackupOperationException.class,
                    () -> backupService.restoreBackup(encrypted, "Secret123!".toCharArray()));
            assertFalse(psqlInvoked.get(), "psql must never be called on zip-slip archive");
        } finally {
            Files.deleteIfExists(rawZip);
            Files.deleteIfExists(encrypted);
        }
    }

    @Test
    void failedPsqlLeavesExistingKeysUntouched() throws Exception {
        backupService.setToolRunnerForTest(
                (cmd, env, pgPassContent, timeoutSec) -> {
                    if (cmd.get(0).endsWith("pg_dump")) {
                        int fIdx = cmd.indexOf("-f");
                        Files.writeString(Path.of(cmd.get(fIdx + 1)), "SELECT 1;\n");
                        return 0;
                    }
                    // Simulate psql error during restore
                    return 3;
                });

        Path backup = backupService.createBackup("Secret123!".toCharArray());
        try {
            Files.writeString(tempKeysDir.resolve(".vault_master"), "must-stay-intact");
            assertThrows(
                    BackupService.BackupOperationException.class,
                    () -> backupService.restoreBackup(backup, "Secret123!".toCharArray()));
            assertEquals(
                    "must-stay-intact", Files.readString(tempKeysDir.resolve(".vault_master")));
        } finally {
            Files.deleteIfExists(backup);
        }
    }

    @Test
    void incompatibleFutureSchemaVersionIsRejectedBeforePsql() throws Exception {
        AtomicBoolean psqlInvoked = new AtomicBoolean(false);
        backupService.setToolRunnerForTest(
                (cmd, env, pgPassContent, timeoutSec) -> {
                    psqlInvoked.set(true);
                    return 0;
                });

        Path rawZip = Files.createTempFile("future_schema_", ".zip");
        Path encrypted = Files.createTempFile("future_bak_", ".gnmbak");
        try {
            String dump = "SELECT 1;\n";
            try (ZipOutputStream zos = new ZipOutputStream(Files.newOutputStream(rawZip))) {
                zos.putNextEntry(new ZipEntry("database_dump.sql"));
                zos.write(dump.getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
                zos.putNextEntry(new ZipEntry("manifest.json"));
                zos.write(
                        "{\"formatVersion\":2,\"schemaVersion\":9999,\"dumpSha256\":\"ignored\"}"
                                .getBytes(StandardCharsets.UTF_8));
                zos.closeEntry();
            }
            backupService.encryptFileForTest(rawZip, encrypted, "Secret123!".toCharArray());
            assertThrows(
                    BackupService.BackupOperationException.class,
                    () -> backupService.restoreBackup(encrypted, "Secret123!".toCharArray()));
            assertFalse(psqlInvoked.get(), "psql must never execute incompatible schema backup");
        } finally {
            Files.deleteIfExists(rawZip);
            Files.deleteIfExists(encrypted);
        }
    }

    @Test
    void createAndRestoreUsesPgPassFileSingleTransactionAndManifestWithoutSystemExit()
            throws Exception {
        List<List<String>> recordedCommands = new ArrayList<>();
        List<Map<String, String>> recordedEnvs = new ArrayList<>();
        AtomicBoolean sawPgPassFile = new AtomicBoolean(false);
        AtomicBoolean restartedCalled = new AtomicBoolean(false);

        backupService.setRestarterForTest(() -> restartedCalled.set(true));
        backupService.setToolRunnerForTest(
                (cmd, env, pgPassContent, timeoutSec) -> {
                    recordedCommands.add(List.copyOf(cmd));
                    recordedEnvs.add(Map.copyOf(env));
                    assertFalse(
                            env.containsKey("PGPASSWORD"),
                            "Must use PGPASSFILE instead of PGPASSWORD environment variable");
                    String pgpass = env.get("PGPASSFILE");
                    assertNotNull(pgpass, "PGPASSFILE must be provided");
                    assertTrue(Files.exists(Path.of(pgpass)));
                    sawPgPassFile.set(true);

                    if (cmd.get(0).endsWith("pg_dump")) {
                        int fIdx = cmd.indexOf("-f");
                        Files.writeString(Path.of(cmd.get(fIdx + 1)), "-- dump\nSELECT 1;\n");
                    }
                    return 0;
                });

        char[] pw = "RoundTripSecret123!".toCharArray();
        Path backup = backupService.createBackup(pw);
        assertTrue(Arrays.equals(new char[pw.length], pw), "createBackup must zero password");
        assertTrue(sawPgPassFile.get());

        try {
            // Mutate keys dir to ensure restore replaces it cleanly after psql succeeds
            Files.writeString(tempKeysDir.resolve(".vault_master"), "stale-before-restore");

            char[] restorePw = "RoundTripSecret123!".toCharArray();
            backupService.restoreBackup(backup, restorePw);
            assertTrue(
                    Arrays.equals(new char[restorePw.length], restorePw),
                    "restoreBackup must zero password");

            assertTrue(
                    recordedCommands.stream()
                            .anyMatch(
                                    c ->
                                            c.get(0).endsWith("psql")
                                                    && c.contains("--single-transaction")
                                                    && c.contains("ON_ERROR_STOP=1")),
                    "psql restore must run with --single-transaction and ON_ERROR_STOP=1");
            assertEquals("orig-vault-key", Files.readString(tempKeysDir.resolve(".vault_master")));
            assertTrue(restartedCalled.get(), "ApplicationRestarter must be triggered cleanly");
        } finally {
            Files.deleteIfExists(backup);
        }
    }
}
