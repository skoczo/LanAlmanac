package com.gnm.service;

import static io.restassured.RestAssured.given;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.analytics.DeviceUptimeDaily;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.FingerprintCorrelationEvent;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.ThreatEvent;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import javax.crypto.AEADBadTagException;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

@QuarkusTest
class RetentionAndScheduledBackupTest {

    @Inject RetentionService retentionService;
    @Inject ScheduledBackupService scheduledBackupService;
    @Inject BackupService backupService;
    @Inject VaultEngine vaultEngine;

    @TempDir Path backupDir;

    @BeforeEach
    @AfterEach
    void cleanup() {
        backupService.resetToolRunnerForTest();
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            DeviceUptimeDaily.deleteAll();
                            DeviceStatusHistory.deleteAll();
                            FingerprintCorrelationEvent.deleteAll();
                            ThreatEvent.deleteAll();
                            PhysicalDevice.deleteAll();
                        });
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void retentionRollupAndPurgeDeletesOnlyExpiredRowsAndPreservesUnresolvedThreats() {
        Instant fixedNow = Instant.parse("2026-11-26T02:15:00Z");
        Clock fixedClock = Clock.fixed(fixedNow, ZoneOffset.UTC);

        // Configure 30-day retention via Settings API and verify invalid rejection
        given().contentType("application/json")
                .body(Map.of("value", "0"))
                .when()
                .put("/api/settings/retention.status_history.days")
                .then()
                .statusCode(400);

        given().contentType("application/json")
                .body(Map.of("value", "30"))
                .when()
                .put("/api/settings/retention.status_history.days")
                .then()
                .statusCode(200);

        given().contentType("application/json")
                .body(Map.of("value", "30"))
                .when()
                .put("/api/settings/retention.resolved_threat.days")
                .then()
                .statusCode(200);

        UUID devId =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice d = new PhysicalDevice();
                                    d.displayName = "retention-host";
                                    d.deviceType = DeviceType.SERVER;
                                    d.status = DeviceStatus.ONLINE;
                                    d.firstSeen = fixedNow.minus(100, ChronoUnit.DAYS);
                                    d.lastSeen = fixedNow;
                                    d.persist();

                                    // 45-day-old history rows (should roll up and purge)
                                    Instant oldDay = fixedNow.minus(45, ChronoUnit.DAYS);
                                    DeviceStatusHistory h1 = new DeviceStatusHistory();
                                    h1.physicalDevice = d;
                                    h1.status = DeviceStatus.ONLINE;
                                    h1.ipAddress = "192.168.1.90";
                                    h1.timestamp = oldDay;
                                    h1.persist();

                                    DeviceStatusHistory h2 = new DeviceStatusHistory();
                                    h2.physicalDevice = d;
                                    h2.status = DeviceStatus.OFFLINE;
                                    h2.ipAddress = "192.168.1.90";
                                    h2.timestamp = oldDay.plus(1, ChronoUnit.HOURS);
                                    h2.persist();

                                    // Recent 5-day-old history row (must stay)
                                    DeviceStatusHistory hRecent = new DeviceStatusHistory();
                                    hRecent.physicalDevice = d;
                                    hRecent.status = DeviceStatus.ONLINE;
                                    hRecent.ipAddress = "192.168.1.90";
                                    hRecent.timestamp = fixedNow.minus(5, ChronoUnit.DAYS);
                                    hRecent.persist();

                                    // Old resolved threat (purge) & old unresolved threat (keep)
                                    ThreatEvent oldResolved = new ThreatEvent();
                                    oldResolved.severity = "LOW";
                                    oldResolved.description = "Old resolved threat";
                                    oldResolved.resolved = true;
                                    oldResolved.detectedAt = fixedNow.minus(45, ChronoUnit.DAYS);
                                    oldResolved.persist();

                                    ThreatEvent oldUnresolved = new ThreatEvent();
                                    oldUnresolved.severity = "HIGH";
                                    oldUnresolved.description = "Old unresolved threat";
                                    oldUnresolved.resolved = false;
                                    oldUnresolved.detectedAt = fixedNow.minus(45, ChronoUnit.DAYS);
                                    oldUnresolved.persist();

                                    return d.id;
                                });

        RetentionService.PurgeSummary summary = retentionService.runPurge(fixedClock);
        assertEquals(2, summary.statusHistoryPurged());
        assertEquals(1, summary.resolvedThreatsPurged());

        assertEquals(1, DeviceStatusHistory.count("physicalDevice.id", devId));
        assertEquals(1, ThreatEvent.count("resolved = false"));
        assertEquals(0, ThreatEvent.count("resolved = true"));

        List<DeviceUptimeDaily> rollups = DeviceUptimeDaily.list("physicalDeviceId", devId);
        assertFalse(rollups.isEmpty(), "Uptime daily roll-up must be saved before pruning history");
        assertTrue(rollups.getFirst().transitions >= 1);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void scheduledBackupUsesDedicatedBackupKeyWhileVaultRemainsSealedAndPrunesOldFiles()
            throws Exception {
        vaultEngine.lockVault();
        assertFalse(vaultEngine.isUnsealed(), "Vault must stay sealed during scheduled backup");

        Path tempKeys = backupDir.resolve("keys");
        Files.createDirectories(tempKeys);
        Files.writeString(tempKeys.resolve("publicKey.pem"), "dummy-pub");
        backupService.setKeysDirForTest(tempKeys);
        backupService.setToolRunnerForTest(
                (cmd, env, pgPass, timeout) -> {
                    int fIdx = cmd.indexOf("-f");
                    if (fIdx >= 0 && fIdx + 1 < cmd.size()) {
                        Files.writeString(Path.of(cmd.get(fIdx + 1)), "-- scheduled sql\n");
                    }
                    return 0;
                });

        given().contentType("application/json")
                .body(Map.of("value", "true"))
                .when()
                .put("/api/settings/backup.schedule.enabled")
                .then()
                .statusCode(200);
        given().contentType("application/json")
                .body(Map.of("value", "2"))
                .when()
                .put("/api/settings/backup.schedule.retain-count")
                .then()
                .statusCode(200);

        String backupKey = "DedicatedBackupSecretKey123!";
        for (int i = 0; i < 3; i++) {
            Path created = scheduledBackupService.runBackupOnce(backupDir, backupKey.toCharArray());
            assertNotNull(created);
            assertTrue(Files.exists(created));
            backupService.verifyBackupArchive(created, backupKey.toCharArray());
            IllegalArgumentException wrongKeyEx =
                    assertThrows(
                            IllegalArgumentException.class,
                            () ->
                                    backupService.verifyBackupArchive(
                                            created, "WrongKey123456!".toCharArray()));
            assertTrue(
                    hasCause(wrongKeyEx, AEADBadTagException.class),
                    "Wrong backup key must fail AEAD verification");
        }

        assertFalse(vaultEngine.isUnsealed(), "Vault must remain sealed after scheduled backup");
        long remainingCount;
        try (var stream = Files.list(backupDir)) {
            remainingCount =
                    stream.filter(p -> p.getFileName().toString().endsWith(".gnmbak")).count();
        }
        assertEquals(2L, remainingCount, "Old backups beyond retain-count=2 must be pruned");
    }

    private static boolean hasCause(Throwable t, Class<? extends Throwable> target) {
        Throwable cur = t;
        while (cur != null) {
            if (target.isInstance(cur)) {
                return true;
            }
            cur = cur.getCause();
        }
        return false;
    }
}
