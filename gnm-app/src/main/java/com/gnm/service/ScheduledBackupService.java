package com.gnm.service;

import com.gnm.audit.AuditService;
import com.gnm.model.GlobalSetting;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.format.DateTimeFormatter;
import java.util.Arrays;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

/**
 * Automated encrypted backup scheduler using a dedicated {@code GNM_BACKUP_KEY} ({@code
 * gnm.backup.key}) independent of the Credential Vault master key.
 */
@ApplicationScoped
public class ScheduledBackupService {

    private static final Logger LOG = Logger.getLogger(ScheduledBackupService.class);
    private static final DateTimeFormatter TS_FMT =
            DateTimeFormatter.ofPattern("yyyyMMdd'T'HHmmss").withZone(ZoneOffset.UTC);

    @ConfigProperty(name = "gnm.backup.key")
    java.util.Optional<String> configuredBackupKey;

    @ConfigProperty(name = "gnm.backup.schedule.dir", defaultValue = "backups")
    String configuredBackupDir;

    private final BackupService backupService;
    private final AuditService auditService;
    private final Clock clock;

    @Inject
    public ScheduledBackupService(
            BackupService backupService, AuditService auditService, Clock clock) {
        this.backupService = backupService;
        this.auditService = auditService;
        this.clock = clock;
    }

    @Scheduled(
            cron = "${gnm.backup.cron:0 0 3 * * ?}",
            identity = "scheduled-encrypted-backup-job",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void scheduledBackup() {
        boolean enabled =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    GlobalSetting s =
                                            GlobalSetting.findById("backup.schedule.enabled");
                                    return s != null && "true".equalsIgnoreCase(s.value);
                                });
        if (!enabled) {
            return;
        }
        String rawKey = configuredBackupKey != null ? configuredBackupKey.orElse("") : "";
        if (rawKey.isBlank()) {
            LOG.warn("Scheduled backups are enabled but gnm.backup.key (GNM_BACKUP_KEY) is unset.");
            return;
        }
        char[] keyChars = rawKey.toCharArray();
        try {
            runBackupOnce(Path.of(configuredBackupDir), keyChars);
        } catch (Exception e) {
            LOG.error("Scheduled backup execution failed", e);
        } finally {
            Arrays.fill(keyChars, '\0');
        }
    }

    public Path runBackupOnce(Path targetDir, char[] backupKey) throws Exception {
        if (backupKey == null || backupKey.length == 0) {
            throw new IllegalArgumentException("Dedicated backup key is required");
        }
        char[] backupPw = Arrays.copyOf(backupKey, backupKey.length);
        char[] verifyPw = Arrays.copyOf(backupKey, backupKey.length);
        Arrays.fill(backupKey, '\0');

        Path created = null;
        try {
            Path tempArchive = backupService.createBackup(backupPw);
            Files.createDirectories(targetDir);
            applyStrictPermissions(targetDir, true);

            String stamp = TS_FMT.format(clock != null ? clock.instant() : Instant.now());
            String suffix = String.valueOf(System.nanoTime() % 10000);
            created = targetDir.resolve("gnm_sched_" + stamp + "_" + suffix + ".gnmbak");
            Files.move(tempArchive, created, StandardCopyOption.REPLACE_EXISTING);
            applyStrictPermissions(created, false);

            // Integrity dry-run verification without disturbing VaultEngine or live DB
            backupService.verifyBackupArchive(created, verifyPw);

            int retainCount = readRetainCount();
            pruneOldBackups(targetDir, retainCount);

            if (auditService != null) {
                auditService.recordSystem(
                        "system",
                        "SCHEDULED_BACKUP",
                        "BACKUP",
                        created.getFileName().toString(),
                        "SUCCESS",
                        null,
                        Map.of("retainCount", retainCount));
            }
            return created;
        } catch (Exception e) {
            if (auditService != null) {
                auditService.recordSystem(
                        "system",
                        "SCHEDULED_BACKUP",
                        "BACKUP",
                        created != null ? created.getFileName().toString() : "scheduled",
                        "ERROR",
                        "SCHEDULED_BACKUP_FAILED",
                        null);
            }
            throw e;
        } finally {
            Arrays.fill(backupPw, '\0');
            Arrays.fill(verifyPw, '\0');
        }
    }

    private static void pruneOldBackups(Path dir, int retainCount) throws IOException {
        List<Path> backups;
        try (var stream = Files.list(dir)) {
            backups =
                    stream.filter(
                                    p ->
                                            Files.isRegularFile(p)
                                                    && p.getFileName()
                                                            .toString()
                                                            .endsWith(".gnmbak"))
                            .sorted(
                                    Comparator.comparingLong(
                                                    (Path p) -> {
                                                        try {
                                                            return Files.getLastModifiedTime(p)
                                                                    .toMillis();
                                                        } catch (IOException e) {
                                                            return 0L;
                                                        }
                                                    })
                                            .thenComparing(p -> p.getFileName().toString()))
                            .toList();
        }
        int excess = backups.size() - retainCount;
        for (int i = 0; i < excess; i++) {
            Files.deleteIfExists(backups.get(i));
        }
    }

    private static int readRetainCount() {
        return QuarkusTransaction.requiringNew()
                .call(
                        () -> {
                            GlobalSetting setting =
                                    GlobalSetting.findById("backup.schedule.retain-count");
                            if (setting != null && setting.value != null) {
                                try {
                                    int parsed = Integer.parseInt(setting.value.trim());
                                    if (parsed >= 1 && parsed <= 90) {
                                        return parsed;
                                    }
                                } catch (NumberFormatException ignored) {
                                    // default
                                }
                            }
                            return 7;
                        });
    }

    private static void applyStrictPermissions(Path path, boolean directory) throws IOException {
        try {
            Set<PosixFilePermission> perms =
                    directory
                            ? Set.of(
                                    PosixFilePermission.OWNER_READ,
                                    PosixFilePermission.OWNER_WRITE,
                                    PosixFilePermission.OWNER_EXECUTE)
                            : Set.of(
                                    PosixFilePermission.OWNER_READ,
                                    PosixFilePermission.OWNER_WRITE);
            Files.setPosixFilePermissions(path, perms);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX FS fallback
        }
    }
}
