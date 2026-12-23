package com.gnm.analytics;

import java.util.List;
import java.util.UUID;

/** DTO projections for network health analytics and flap detection (P2-11). */
public final class NetworkHealthDtos {

    private NetworkHealthDtos() {}

    public record FlappingDeviceDto(
            UUID deviceId, String displayName, long transitions24h, String currentStatus) {}

    public record SubsystemStatusDto(String database, String vault, boolean discoveryEnabled) {}

    public record NetworkHealthSummaryDto(
            int visibleDeviceCount,
            int onlineCount,
            int offlineCount,
            double fleetUptimePercent,
            List<FlappingDeviceDto> flappingDevices,
            SubsystemStatusDto subsystems) {}
}
