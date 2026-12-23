package com.gnm.service;

import com.gnm.analytics.DeviceUptimeDaily;
import com.gnm.audit.AuditService;
import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.GlobalSetting;
import com.gnm.model.enums.DeviceStatus;
import io.micrometer.core.instrument.Counter;
import io.micrometer.core.instrument.MeterRegistry;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.scheduler.Scheduled;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import java.sql.Timestamp;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.time.temporal.ChronoUnit;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jboss.logging.Logger;

/**
 * Executes GUI-configurable, batched data retention purges while rolling up expired {@code
 * device_status_history} events into {@link DeviceUptimeDaily}.
 */
@ApplicationScoped
public class RetentionService {

    private static final Logger LOG = Logger.getLogger(RetentionService.class);
    private static final int BATCH_LIMIT = 1000;

    public record PurgeSummary(
            int statusHistoryPurged,
            int correlationEventsPurged,
            int patchJobsPurged,
            int packageScansPurged,
            int resolvedThreatsPurged) {}

    private final EntityManager em;
    private final Clock clock;
    private final AuditService auditService;
    private final Counter purgedCounter;

    @Inject
    public RetentionService(
            EntityManager em, Clock clock, AuditService auditService, MeterRegistry meterRegistry) {
        this.em = em;
        this.clock = clock;
        this.auditService = auditService;
        this.purgedCounter =
                Counter.builder("gnm.retention.purged")
                        .description("Total expired historical rows purged by retention")
                        .register(meterRegistry);
    }

    @Scheduled(
            cron = "0 15 2 * * ?",
            identity = "nightly-retention-job",
            concurrentExecution = Scheduled.ConcurrentExecution.SKIP)
    void scheduledPurge() {
        runPurge(clock);
    }

    public PurgeSummary runPurge(Clock effectiveClock) {
        Instant now = (effectiveClock != null ? effectiveClock : Clock.systemUTC()).instant();

        int statusDays = readDaysSetting("retention.status_history.days", 90);
        int corrDays = readDaysSetting("retention.correlation_event.days", 90);
        int patchDays = readDaysSetting("retention.patch_job.days", 180);
        int scanDays = readDaysSetting("retention.package_scan.days", 180);
        int threatDays = readDaysSetting("retention.resolved_threat.days", 180);
        boolean rollupEnabled = readBooleanSetting("retention.uptime_rollup.enabled", true);

        Instant statusCutoff = now.minus(statusDays, ChronoUnit.DAYS);
        if (rollupEnabled) {
            rollUpStatusHistoryBefore(statusCutoff);
        }

        int statusPurged =
                purgeInBatches(
                        "DELETE FROM device_status_history WHERE id IN ("
                                + "SELECT id FROM device_status_history WHERE timestamp < ?1 LIMIT ?2)",
                        statusCutoff);
        int corrPurged =
                purgeInBatches(
                        "DELETE FROM fingerprint_correlation_event WHERE id IN ("
                                + "SELECT id FROM fingerprint_correlation_event WHERE timestamp < ?1 LIMIT ?2)",
                        now.minus(corrDays, ChronoUnit.DAYS));
        int scanPurged =
                purgeInBatches(
                        "DELETE FROM device_package_scan WHERE id IN ("
                                + "SELECT id FROM device_package_scan WHERE started_at < ?1 LIMIT ?2)",
                        now.minus(scanDays, ChronoUnit.DAYS));
        Instant patchCutoff = now.minus(patchDays, ChronoUnit.DAYS);
        purgeInBatches(
                "DELETE FROM patch_job_log WHERE job_id IN ("
                        + "SELECT id FROM patch_job WHERE created_at < ?1 "
                        + "AND status IN ('SUCCEEDED', 'FAILED', 'CANCELLED') LIMIT ?2)",
                patchCutoff);
        int patchPurged =
                purgeInBatches(
                        "DELETE FROM patch_job WHERE id IN ("
                                + "SELECT id FROM patch_job WHERE created_at < ?1 "
                                + "AND status IN ('SUCCEEDED', 'FAILED', 'CANCELLED') LIMIT ?2)",
                        patchCutoff);
        int threatPurged =
                purgeInBatches(
                        "DELETE FROM threat_event WHERE id IN ("
                                + "SELECT id FROM threat_event WHERE resolved = true AND detected_at < ?1 LIMIT ?2)",
                        now.minus(threatDays, ChronoUnit.DAYS));

        int total = statusPurged + corrPurged + scanPurged + patchPurged + threatPurged;
        if (total > 0) {
            purgedCounter.increment(total);
            LOG.infof(
                    "Retention purge complete: status=%d corr=%d scans=%d patch=%d threats=%d",
                    statusPurged, corrPurged, scanPurged, patchPurged, threatPurged);
        }
        if (auditService != null) {
            auditService.recordSystem(
                    "system",
                    "RETENTION_PURGE",
                    "DATABASE",
                    "retention",
                    "SUCCESS",
                    null,
                    Map.of(
                            "statusHistoryPurged", statusPurged,
                            "correlationEventsPurged", corrPurged,
                            "packageScansPurged", scanPurged,
                            "patchJobsPurged", patchPurged,
                            "resolvedThreatsPurged", threatPurged));
        }

        return new PurgeSummary(statusPurged, corrPurged, patchPurged, scanPurged, threatPurged);
    }

    private void rollUpStatusHistoryBefore(Instant cutoff) {
        QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            List<DeviceStatusHistory> rows =
                                    DeviceStatusHistory.find(
                                                    "timestamp < ?1 order by physicalDevice.id asc, timestamp asc",
                                                    cutoff)
                                            .list();
                            if (rows.isEmpty()) {
                                return;
                            }
                            record BucketKey(UUID deviceId, LocalDate day) {}
                            Map<BucketKey, DeviceUptimeDaily> buckets = new HashMap<>();
                            Map<UUID, DeviceStatusHistory> prevByDevice = new HashMap<>();

                            for (DeviceStatusHistory row : rows) {
                                if (row.physicalDevice == null || row.timestamp == null) {
                                    continue;
                                }
                                UUID devId = row.physicalDevice.id;
                                LocalDate day = row.timestamp.atZone(ZoneOffset.UTC).toLocalDate();
                                BucketKey key = new BucketKey(devId, day);
                                DeviceUptimeDaily daily =
                                        buckets.computeIfAbsent(
                                                key,
                                                k -> {
                                                    DeviceUptimeDaily existing =
                                                            DeviceUptimeDaily.findById(
                                                                    new DeviceUptimeDaily.UptimeKey(
                                                                            k.deviceId(), k.day()));
                                                    if (existing != null) {
                                                        return existing;
                                                    }
                                                    DeviceUptimeDaily fresh =
                                                            new DeviceUptimeDaily();
                                                    fresh.physicalDeviceId = k.deviceId();
                                                    fresh.day = k.day();
                                                    return fresh;
                                                });

                                DeviceStatusHistory prev = prevByDevice.put(devId, row);
                                if (prev != null) {
                                    long secs =
                                            Math.max(
                                                    0,
                                                    Math.min(
                                                            86400,
                                                            Duration.between(
                                                                            prev.timestamp,
                                                                            row.timestamp)
                                                                    .getSeconds()));
                                    if (prev.status == DeviceStatus.ONLINE) {
                                        daily.onlineSeconds += (int) secs;
                                    } else {
                                        daily.offlineSeconds += (int) secs;
                                    }
                                    if (prev.status != row.status) {
                                        daily.transitions++;
                                    }
                                }
                            }
                            for (DeviceUptimeDaily daily : buckets.values()) {
                                daily.persist();
                            }
                        });
    }

    private int purgeInBatches(String nativeDeleteSql, Instant cutoff) {
        int totalDeleted = 0;
        while (true) {
            int deleted =
                    QuarkusTransaction.requiringNew()
                            .call(
                                    () ->
                                            em.createNativeQuery(nativeDeleteSql)
                                                    .setParameter(1, Timestamp.from(cutoff))
                                                    .setParameter(2, BATCH_LIMIT)
                                                    .executeUpdate());
            totalDeleted += deleted;
            if (deleted < BATCH_LIMIT) {
                break;
            }
        }
        return totalDeleted;
    }

    private static int readDaysSetting(String key, int defaultDays) {
        return QuarkusTransaction.requiringNew()
                .call(
                        () -> {
                            GlobalSetting setting = GlobalSetting.findById(key);
                            if (setting != null && setting.value != null) {
                                try {
                                    int parsed = Integer.parseInt(setting.value.trim());
                                    if (parsed >= 1 && parsed <= 3650) {
                                        return parsed;
                                    }
                                } catch (NumberFormatException ignored) {
                                    // fallback
                                }
                            }
                            return defaultDays;
                        });
    }

    private static boolean readBooleanSetting(String key, boolean defaultValue) {
        return QuarkusTransaction.requiringNew()
                .call(
                        () -> {
                            GlobalSetting setting = GlobalSetting.findById(key);
                            if (setting != null && setting.value != null) {
                                return Boolean.parseBoolean(setting.value.trim());
                            }
                            return defaultValue;
                        });
    }
}
