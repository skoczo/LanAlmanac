package com.gnm.service;

import com.gnm.dto.backup.*;
import com.gnm.model.*;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.transaction.Transactional;
import java.time.Instant;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

@ApplicationScoped
@SuppressWarnings({"java:S5443", "java:S4036"})
public class BackupService {

    public static final String CURRENT_BACKUP_VERSION = "4";
    private final BackupEntityMapper entityMapper = new BackupEntityMapper();
    private final BackupArchiveCryptoHelper archiveCrypto = new BackupArchiveCryptoHelper();

    @Transactional
    public LanAlmanacBackup exportData(boolean includeSecrets) {
        LanAlmanacBackup backup = new LanAlmanacBackup();
        backup.version = CURRENT_BACKUP_VERSION;
        backup.exportDate = Instant.now();

        List<PhysicalDevice> devices = PhysicalDevice.listAll();
        backup.devices =
                devices.stream().map(d -> entityMapper.toBackup(d, includeSecrets)).toList();

        List<NetworkLink> links = NetworkLink.listAll();
        backup.links = links.stream().map(entityMapper::toBackup).toList();

        return backup;
    }

    @Transactional
    public void importData(LanAlmanacBackup backup) {
        // Wipe existing data
        NetworkLink.deleteAll();
        PhysicalDevice.deleteAll(); // Cascade will delete credentials, identities, fingerprints
        PhysicalDevice.getEntityManager().flush();

        Map<UUID, PhysicalDevice> deviceMap = new HashMap<>();

        // Insert new data
        if (backup.devices != null) {
            for (PhysicalDeviceBackup db : backup.devices) {
                UUID oldId = db.id;
                db.id = null; // Clear ID so Hibernate treats it as new
                PhysicalDevice device = entityMapper.fromBackup(db);
                device.persist();
                deviceMap.put(oldId, device);
            }
        }

        if (backup.links != null) {
            for (NetworkLinkBackup lb : backup.links) {
                lb.id = null;
                NetworkLink link = entityMapper.fromBackup(lb);
                if (lb.sourceDeviceId != null && deviceMap.containsKey(lb.sourceDeviceId)) {
                    link.sourceDevice = deviceMap.get(lb.sourceDeviceId);
                } else {
                    link.sourceDevice = null;
                }
                if (lb.targetDeviceId != null && deviceMap.containsKey(lb.targetDeviceId)) {
                    link.targetDevice = deviceMap.get(lb.targetDeviceId);
                } else {
                    link.targetDevice = null;
                }
                link.persist();
            }
        }
    }

    // --- NEW FULL BACKUP LOGIC (ZIP + AES-256-GCM) ---
    private static final org.jboss.logging.Logger LOG =
            org.jboss.logging.Logger.getLogger(BackupService.class);

    @org.eclipse.microprofile.config.inject.ConfigProperty(name = "quarkus.datasource.jdbc.url")
    String jdbcUrl;

    @org.eclipse.microprofile.config.inject.ConfigProperty(name = "quarkus.datasource.username")
    String dbUser;

    @org.eclipse.microprofile.config.inject.ConfigProperty(name = "quarkus.datasource.password")
    String dbPassword;

    private static final String KEYS_DIR = "keys";
    private static final String DUMP_FILE_NAME = "database_dump.sql";
    private static final String MANIFEST_FILE_NAME = "manifest.json";
    private static final int BACKUP_FORMAT_VERSION = 2;

    @org.eclipse.microprofile.config.inject.ConfigProperty(
            name = "gnm.backup.max-uncompressed-bytes",
            defaultValue = "2147483648")
    long maxUncompressedBytes = 2147483648L;

    @org.eclipse.microprofile.config.inject.ConfigProperty(
            name = "gnm.backup.timeout-seconds",
            defaultValue = "300")
    int backupTimeoutSeconds = 300;

    @FunctionalInterface
    public interface PgToolRunner {
        int run(
                List<String> command,
                Map<String, String> env,
                String pgPassContent,
                int timeoutSeconds)
                throws java.io.IOException, InterruptedException;
    }

    public static class BackupOperationException extends RuntimeException {
        private final String errorCode;

        public BackupOperationException(String errorCode, String message) {
            super(message);
            this.errorCode = errorCode;
        }

        public BackupOperationException(String errorCode, String message, Throwable cause) {
            super(message, cause);
            this.errorCode = errorCode;
        }

        public String errorCode() {
            return errorCode;
        }
    }

    private final java.util.concurrent.atomic.AtomicReference<PgToolRunner> toolRunnerOverride =
            new java.util.concurrent.atomic.AtomicReference<>();
    private final java.util.concurrent.atomic.AtomicReference<com.gnm.ports.ApplicationRestarter>
            restarterOverride = new java.util.concurrent.atomic.AtomicReference<>();
    private final java.util.concurrent.atomic.AtomicReference<java.nio.file.Path> keysDirOverride =
            new java.util.concurrent.atomic.AtomicReference<>();

    @jakarta.inject.Inject com.gnm.ports.ApplicationRestarter applicationRestarter;
    @jakarta.inject.Inject com.gnm.ports.ProcessRunner processRunner;
    @jakarta.inject.Inject java.time.Clock clock;
    @jakarta.inject.Inject com.gnm.audit.AuditService auditService;

    public void setToolRunnerForTest(PgToolRunner runner) {
        this.toolRunnerOverride.set(runner);
    }

    public void resetToolRunnerForTest() {
        this.toolRunnerOverride.set(null);
        this.restarterOverride.set(null);
        this.keysDirOverride.set(null);
    }

    void setRestarterForTest(com.gnm.ports.ApplicationRestarter restarter) {
        this.restarterOverride.set(restarter);
    }

    void setKeysDirForTest(java.nio.file.Path keysDir) {
        this.keysDirOverride.set(keysDir);
    }

    private java.nio.file.Path resolveKeysDir() {
        java.nio.file.Path override = keysDirOverride.get();
        return override != null ? override : java.nio.file.Paths.get(KEYS_DIR);
    }

    void encryptFileForTest(
            java.nio.file.Path inputFile, java.nio.file.Path outputFile, char[] password)
            throws Exception {
        archiveCrypto.encryptFile(inputFile, outputFile, password);
    }

    public void verifyBackupArchive(java.nio.file.Path encryptedBackup, char[] password)
            throws Exception {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Backup password is required");
        }
        java.nio.file.Path tempDir =
                java.nio.file.Files.createTempDirectory(
                        java.nio.file.Paths.get("").toAbsolutePath(), "gnm_verify_");
        java.nio.file.Path zipFile = tempDir.resolve("verify.zip");
        try {
            archiveCrypto.decryptFile(encryptedBackup, zipFile, password);
            archiveCrypto.unzip(
                    zipFile,
                    tempDir,
                    maxUncompressedBytes,
                    BackupArchiveCryptoHelper.DEFAULT_MAX_ZIP_ENTRIES);
            if (!java.nio.file.Files.exists(tempDir.resolve(DUMP_FILE_NAME))) {
                throw new BackupOperationException(
                        "BACKUP_INVALID", "Verified archive is missing database dump");
            }
        } finally {
            java.util.Arrays.fill(password, '\0');
            archiveCrypto.deleteDirectory(tempDir);
        }
    }

    public java.nio.file.Path createBackup(String password) throws Exception {
        if (password == null) {
            throw new IllegalArgumentException("Backup password is required");
        }
        return createBackup(password.toCharArray());
    }

    public java.nio.file.Path createBackup(char[] password) throws Exception {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Backup password is required");
        }
        java.nio.file.Path tempDir =
                java.nio.file.Files.createTempDirectory(
                        java.nio.file.Paths.get("").toAbsolutePath(), "gnm_backup_");
        java.nio.file.Path dumpFile = tempDir.resolve(DUMP_FILE_NAME);
        java.nio.file.Path encryptedFile = null;
        try {
            runPgDump(dumpFile);
            java.nio.file.Path manifestFile = tempDir.resolve(MANIFEST_FILE_NAME);
            writeManifest(dumpFile, manifestFile);
            java.nio.file.Path zipFile = tempDir.resolve("backup.zip");
            archiveCrypto.createZip(
                    dumpFile,
                    DUMP_FILE_NAME,
                    manifestFile,
                    MANIFEST_FILE_NAME,
                    resolveKeysDir(),
                    KEYS_DIR,
                    zipFile);
            try {
                var attrs =
                        java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                                java.nio.file.attribute.PosixFilePermissions.fromString(
                                        "rw-------"));
                encryptedFile = java.nio.file.Files.createTempFile("gnm_backup_", ".gnmbak", attrs);
            } catch (UnsupportedOperationException e) {
                encryptedFile = java.nio.file.Files.createTempFile("gnm_backup_", ".gnmbak");
            }
            archiveCrypto.encryptFile(zipFile, encryptedFile, password);
            if (auditService != null) {
                auditService.recordFromHttp(
                        null, "BACKUP_DOWNLOAD", "BACKUP", "full", "SUCCESS", null, null, null);
            }
            return encryptedFile;
        } catch (Exception e) {
            if (auditService != null) {
                auditService.recordFromHttp(
                        null,
                        "BACKUP_DOWNLOAD",
                        "BACKUP",
                        "full",
                        "ERROR",
                        e instanceof BackupOperationException boe ? boe.errorCode() : "ERROR",
                        null,
                        null);
            }
            if (encryptedFile != null) {
                java.nio.file.Files.deleteIfExists(encryptedFile);
            }
            throw e;
        } finally {
            java.util.Arrays.fill(password, '\0');
            archiveCrypto.deleteDirectory(tempDir);
        }
    }

    public void restoreBackup(java.nio.file.Path encryptedBackup, String password)
            throws Exception {
        if (password == null) {
            throw new IllegalArgumentException("Backup password is required");
        }
        restoreBackup(encryptedBackup, password.toCharArray());
    }

    public void restoreBackup(java.nio.file.Path encryptedBackup, char[] password)
            throws Exception {
        if (password == null || password.length == 0) {
            throw new IllegalArgumentException("Backup password is required");
        }
        java.nio.file.Path tempDir =
                java.nio.file.Files.createTempDirectory(
                        java.nio.file.Paths.get("").toAbsolutePath(), "gnm_restore_");
        java.nio.file.Path zipFile = tempDir.resolve("backup.zip");
        java.nio.file.Path keysBackupDir = tempDir.resolve("keys_pre_restore_rollback");
        boolean movedOldKeys = false;
        java.nio.file.Path actualKeysDir = resolveKeysDir();
        try {
            archiveCrypto.decryptFile(encryptedBackup, zipFile, password);
            archiveCrypto.unzip(
                    zipFile,
                    tempDir,
                    maxUncompressedBytes,
                    BackupArchiveCryptoHelper.DEFAULT_MAX_ZIP_ENTRIES);

            java.nio.file.Path dumpFile = tempDir.resolve(DUMP_FILE_NAME);
            if (!java.nio.file.Files.exists(dumpFile)) {
                throw new BackupOperationException(
                        "BACKUP_INVALID", "Backup does not contain database dump.");
            }

            java.nio.file.Path manifestFile = tempDir.resolve(MANIFEST_FILE_NAME);
            if (java.nio.file.Files.exists(manifestFile)) {
                validateManifestAndCheckSchema(manifestFile, dumpFile);
            } else {
                LOG.warn("Restoring legacy v1 .gnmbak backup without manifest.json");
            }

            // Stage pre-restore snapshot of keys (and best-effort DB dump) before mutating anything
            if (java.nio.file.Files.exists(actualKeysDir)) {
                archiveCrypto.copyDirectoryRecursively(actualKeysDir, keysBackupDir);
            }
            java.nio.file.Path preRestoreDump = tempDir.resolve("pre_restore_snapshot.sql");
            try {
                runPgDump(preRestoreDump);
            } catch (Exception e) {
                LOG.debug("Pre-restore DB snapshot skipped/unavailable: " + e.getMessage());
            }

            // Execute DB restore atomically inside a single transaction before touching keys/
            runPsqlRestore(dumpFile);
            LOG.info("Restored database cleanly.");

            // Only after DB restore succeeded, swap keys/ atomically
            java.nio.file.Path stagedKeysDir = tempDir.resolve(KEYS_DIR);
            if (java.nio.file.Files.exists(stagedKeysDir)) {
                java.nio.file.Path oldStaging = tempDir.resolve("keys_old_tmp");
                if (java.nio.file.Files.exists(actualKeysDir)) {
                    archiveCrypto.atomicMoveOrCopy(actualKeysDir, oldStaging);
                    movedOldKeys = true;
                }
                archiveCrypto.atomicMoveOrCopy(stagedKeysDir, actualKeysDir);
                LOG.info("Restored keys directory.");
            }

            LOG.info("Backup restored successfully.");
            if (auditService != null) {
                auditService.recordFromHttp(
                        null, "BACKUP_RESTORE", "BACKUP", "full", "SUCCESS", null, null, null);
            }
            com.gnm.ports.ApplicationRestarter restarter = restarterOverride.get();
            if (restarter != null) {
                restarter.requestRestart();
            } else if (applicationRestarter != null) {
                applicationRestarter.requestRestart();
            }
        } catch (Exception e) {
            if (movedOldKeys && java.nio.file.Files.exists(keysBackupDir)) {
                try {
                    archiveCrypto.deleteDirectory(actualKeysDir);
                    archiveCrypto.copyDirectoryRecursively(keysBackupDir, actualKeysDir);
                } catch (Exception rollbackEx) {
                    LOG.error(
                            "Failed rolling back keys directory after restore failure", rollbackEx);
                }
            }
            throw e;
        } finally {
            java.util.Arrays.fill(password, '\0');
            archiveCrypto.deleteDirectory(tempDir);
        }
    }

    private static String resolveCommand(String cmd) {
        for (String dir : List.of("/usr/bin", "/bin", "/usr/sbin", "/sbin")) {
            java.io.File file = new java.io.File(dir, cmd);
            if (file.canExecute()) {
                return file.getAbsolutePath();
            }
        }
        return "/usr/bin/" + cmd;
    }

    private void runPgDump(java.nio.file.Path outputFile) {
        DbConnectionInfo info = parseJdbcUrl(jdbcUrl);
        List<String> cmd =
                List.of(
                        resolveCommand("pg_dump"),
                        "-h",
                        info.host,
                        "-p",
                        String.valueOf(info.port),
                        "-U",
                        dbUser,
                        "-d",
                        info.dbName,
                        "-f",
                        outputFile.toAbsolutePath().toString(),
                        "-a",
                        "--exclude-table=flyway_schema_history");
        int exitCode = executeWithPgPass(cmd, info, "BACKUP_TOOL_MISSING", "pg_dump");
        if (exitCode != 0) {
            throw new BackupOperationException(
                    "BACKUP_FAILED", "pg_dump failed with exit code " + exitCode);
        }
    }

    private void runPsqlRestore(java.nio.file.Path inputFile) {
        DbConnectionInfo info = parseJdbcUrl(jdbcUrl);
        List<String> cmd =
                List.of(
                        resolveCommand("psql"),
                        "-h",
                        info.host,
                        "-p",
                        String.valueOf(info.port),
                        "-U",
                        dbUser,
                        "-d",
                        info.dbName,
                        "--single-transaction",
                        "-v",
                        "ON_ERROR_STOP=1",
                        "-f",
                        inputFile.toAbsolutePath().toString());
        int exitCode = executeWithPgPass(cmd, info, "RESTORE_TOOL_MISSING", "psql");
        if (exitCode != 0) {
            throw new BackupOperationException(
                    "RESTORE_FAILED", "psql restore failed with exit code " + exitCode);
        }
    }

    private int executeWithPgPass(
            List<String> cmd, DbConnectionInfo info, String missingToolCode, String toolName) {
        java.nio.file.Path pgPassFile = null;
        try {
            try {
                var attrs =
                        java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                                java.nio.file.attribute.PosixFilePermissions.fromString(
                                        "rw-------"));
                pgPassFile = java.nio.file.Files.createTempFile("gnm_pgpass_", ".conf", attrs);
            } catch (UnsupportedOperationException e) {
                pgPassFile = java.nio.file.Files.createTempFile("gnm_pgpass_", ".conf");
            }
            String safePass =
                    (dbPassword != null ? dbPassword : "")
                            .replace("\\", "\\\\")
                            .replace(":", "\\:");
            String pgPassContent =
                    info.host
                            + ":"
                            + info.port
                            + ":"
                            + info.dbName
                            + ":"
                            + dbUser
                            + ":"
                            + safePass
                            + "\n";
            java.nio.file.Files.writeString(pgPassFile, pgPassContent);

            java.util.Map<String, String> env = new java.util.HashMap<>();
            env.put("PATH", "/usr/bin:/bin:/usr/sbin:/sbin");
            env.put("PGPASSFILE", pgPassFile.toAbsolutePath().toString());

            PgToolRunner runner = toolRunnerOverride.get();
            if (runner != null) {
                return runner.run(cmd, env, pgPassContent, backupTimeoutSeconds);
            }

            com.gnm.ports.ProcessRunner procRunner =
                    processRunner != null
                            ? processRunner
                            : new com.gnm.ports.DefaultProcessRunner();
            com.gnm.ports.ProcessRunner.ProcessResult result =
                    procRunner.run(
                            new com.gnm.ports.ProcessRunner.ProcessRequest(
                                    cmd,
                                    env,
                                    java.time.Duration.ofSeconds(backupTimeoutSeconds),
                                    null,
                                    false));
            if (result.timedOut()) {
                throw new BackupOperationException(
                        "BACKUP_TIMEOUT",
                        toolName + " timed out after " + backupTimeoutSeconds + "s");
            }
            int exitCode = result.exitCode();
            if (exitCode != 0) {
                LOG.errorf(
                        "%s exited with %d: %s",
                        toolName, exitCode, result.stdout() + result.stderr());
            }
            return exitCode;
        } catch (BackupOperationException e) {
            throw e;
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new BackupOperationException("BACKUP_INTERRUPTED", toolName + " interrupted", e);
        } catch (java.io.IOException e) {
            throw new BackupOperationException(
                    missingToolCode, toolName + " executable unavailable", e);
        } finally {
            if (pgPassFile != null) {
                try {
                    java.nio.file.Files.deleteIfExists(pgPassFile);
                } catch (java.io.IOException ignored) {
                    // best effort cleanup
                }
            }
        }
    }

    private void writeManifest(java.nio.file.Path dumpFile, java.nio.file.Path manifestFile)
            throws Exception {
        int schemaVersion = currentFlywaySchemaVersion();
        String dumpSha256 = archiveCrypto.sha256Hex(dumpFile);
        com.fasterxml.jackson.databind.ObjectMapper mapper =
                new com.fasterxml.jackson.databind.ObjectMapper();
        java.util.Map<String, Object> manifest = new java.util.LinkedHashMap<>();
        manifest.put("formatVersion", BACKUP_FORMAT_VERSION);
        manifest.put("schemaVersion", schemaVersion);
        manifest.put("dumpSha256", dumpSha256);
        manifest.put("createdAt", Instant.now().toString());
        java.nio.file.Files.writeString(
                manifestFile, mapper.writerWithDefaultPrettyPrinter().writeValueAsString(manifest));
    }

    private void validateManifestAndCheckSchema(
            java.nio.file.Path manifestFile, java.nio.file.Path dumpFile) throws Exception {
        com.fasterxml.jackson.databind.ObjectMapper mapper =
                new com.fasterxml.jackson.databind.ObjectMapper();
        com.fasterxml.jackson.databind.JsonNode root =
                mapper.readTree(java.nio.file.Files.readString(manifestFile));
        int schemaVersion = root.path("schemaVersion").asInt(0);
        int currentVersion = currentFlywaySchemaVersion();
        if (schemaVersion > currentVersion) {
            throw new BackupOperationException(
                    "SCHEMA_INCOMPATIBLE",
                    "Backup schema version "
                            + schemaVersion
                            + " is newer than application schema version "
                            + currentVersion);
        }
        String expectedHash = root.path("dumpSha256").asText("");
        if (!expectedHash.isBlank()) {
            String actualHash = archiveCrypto.sha256Hex(dumpFile);
            if (!expectedHash.equalsIgnoreCase(actualHash)) {
                throw new BackupOperationException(
                        "BACKUP_INVALID", "Backup dump SHA-256 checksum mismatch");
            }
        }
    }

    private int currentFlywaySchemaVersion() {
        try {
            return io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                    .call(
                            () -> {
                                Object val =
                                        PhysicalDevice.getEntityManager()
                                                .createNativeQuery(
                                                        "SELECT COALESCE(MAX(CAST(version AS INT)), 0) FROM flyway_schema_history WHERE success = true")
                                                .getSingleResult();
                                return val instanceof Number n ? n.intValue() : 32;
                            });
        } catch (Exception e) {
            return 32;
        }
    }

    private static class DbConnectionInfo {
        String host;
        int port;
        String dbName;
    }

    private DbConnectionInfo parseJdbcUrl(String url) {
        String cleanUrl = url.replace("jdbc:", "");
        java.net.URI uri = java.net.URI.create(cleanUrl);
        DbConnectionInfo info = new DbConnectionInfo();
        info.host = uri.getHost();
        info.port = uri.getPort() == -1 ? 5432 : uri.getPort();
        info.dbName = uri.getPath().substring(1);
        return info;
    }
}
