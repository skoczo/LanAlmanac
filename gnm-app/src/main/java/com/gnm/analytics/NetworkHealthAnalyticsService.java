package com.gnm.analytics;

import com.gnm.analytics.NetworkHealthDtos.FlappingDeviceDto;
import com.gnm.analytics.NetworkHealthDtos.NetworkHealthSummaryDto;
import com.gnm.analytics.NetworkHealthDtos.SubsystemStatusDto;
import com.gnm.auth.AccessPolicy;
import com.gnm.auth.Permissions;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.service.VaultEngine;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import jakarta.persistence.EntityManager;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.LocalDate;
import java.time.ZoneOffset;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;
import java.util.function.Function;
import java.util.stream.Collectors;
import org.eclipse.microprofile.config.inject.ConfigProperty;

/** Computes fleet uptime, 24-hour status flapping indicators, and subsystem readiness (P2-11). */
@ApplicationScoped
public class NetworkHealthAnalyticsService {

    private final AccessPolicy accessPolicy;
    private final VaultEngine vaultEngine;
    private final EntityManager em;
    private final Clock clock;

    @ConfigProperty(name = "gnm.discovery.enabled", defaultValue = "true")
    boolean discoveryEnabled = true;

    @Inject
    public NetworkHealthAnalyticsService(
            AccessPolicy accessPolicy, VaultEngine vaultEngine, EntityManager em, Clock clock) {
        this.accessPolicy = accessPolicy;
        this.vaultEngine = vaultEngine;
        this.em = em;
        this.clock = clock;
    }

    public NetworkHealthSummaryDto getHealthSummary(SecurityIdentity identity, int flapThreshold) {
        int clampedThreshold = Math.max(2, Math.min(flapThreshold, 100));
        Instant now = clock != null ? clock.instant() : Instant.now();
        Instant since24h = now.minus(Duration.ofHours(24));
        LocalDate since30d = LocalDate.ofInstant(now, ZoneOffset.UTC).minusDays(30);

        String vaultState =
                vaultEngine.isUnsealed()
                        ? "UNSEALED"
                        : (vaultEngine.isInitialized() ? "SEALED" : "UNINITIALIZED");
        SubsystemStatusDto subsystems = new SubsystemStatusDto("UP", vaultState, discoveryEnabled);

        Optional<Set<UUID>> scope =
                accessPolicy.visibleDeviceIds(identity, Permissions.DEVICE_VIEW);
        List<PhysicalDevice> devices;
        if (scope.isEmpty()) {
            devices = PhysicalDevice.listAll();
        } else {
            Set<UUID> ids = scope.get();
            if (ids.isEmpty()) {
                return new NetworkHealthSummaryDto(0, 0, 0, 100.0, List.of(), subsystems);
            }
            devices = PhysicalDevice.list("id in ?1", ids);
        }

        int total = devices.size();
        int online = (int) devices.stream().filter(d -> d.status == DeviceStatus.ONLINE).count();
        int offline = (int) devices.stream().filter(d -> d.status == DeviceStatus.OFFLINE).count();

        if (total == 0) {
            return new NetworkHealthSummaryDto(0, 0, 0, 100.0, List.of(), subsystems);
        }

        Map<UUID, PhysicalDevice> deviceById =
                devices.stream()
                        .collect(Collectors.toMap(d -> d.id, Function.identity(), (a, b) -> a));
        Set<UUID> visibleIds = deviceById.keySet();

        List<Object[]> transitionCounts =
                em.createQuery(
                                "SELECT h.physicalDevice.id, COUNT(h) FROM DeviceStatusHistory h "
                                        + "WHERE h.physicalDevice.id IN :ids AND h.timestamp >= :since "
                                        + "GROUP BY h.physicalDevice.id",
                                Object[].class)
                        .setParameter("ids", visibleIds)
                        .setParameter("since", since24h)
                        .getResultList();

        List<FlappingDeviceDto> flapping = new ArrayList<>();
        for (Object[] row : transitionCounts) {
            UUID devId = (UUID) row[0];
            long count = ((Number) row[1]).longValue();
            if (count >= clampedThreshold) {
                PhysicalDevice dev = deviceById.get(devId);
                if (dev != null) {
                    flapping.add(
                            new FlappingDeviceDto(
                                    devId,
                                    dev.displayName,
                                    count,
                                    dev.status != null ? dev.status.name() : "UNKNOWN"));
                }
            }
        }
        flapping.sort(Comparator.comparingLong(FlappingDeviceDto::transitions24h).reversed());

        Object[] uptimeSums =
                em.createQuery(
                                "SELECT COALESCE(SUM(u.onlineSeconds), 0), COALESCE(SUM(u.offlineSeconds), 0) "
                                        + "FROM DeviceUptimeDaily u WHERE u.physicalDeviceId IN :ids AND u.day >= :sinceDay",
                                Object[].class)
                        .setParameter("ids", visibleIds)
                        .setParameter("sinceDay", since30d)
                        .getSingleResult();

        long sumOnline = ((Number) uptimeSums[0]).longValue();
        long sumOffline = ((Number) uptimeSums[1]).longValue();
        double uptimePct;
        if (sumOnline + sumOffline > 0) {
            uptimePct = Math.round((sumOnline * 1000.0) / (sumOnline + sumOffline)) / 10.0;
        } else {
            uptimePct = Math.round((online * 1000.0) / total) / 10.0;
        }

        return new NetworkHealthSummaryDto(
                total, online, offline, uptimePct, List.copyOf(flapping), subsystems);
    }
}
