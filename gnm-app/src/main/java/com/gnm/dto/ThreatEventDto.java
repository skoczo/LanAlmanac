package com.gnm.dto;

import com.gnm.model.ThreatEvent;
import java.time.Instant;
import java.util.UUID;

public record ThreatEventDto(
        UUID id,
        String severity,
        String description,
        UUID physicalDeviceId,
        String ipAddress,
        String macAddress,
        Instant detectedAt,
        boolean resolved,
        String notes) {

    public static ThreatEventDto fromEntity(ThreatEvent entity) {
        if (entity == null) {
            return null;
        }
        return new ThreatEventDto(
                entity.id,
                entity.severity,
                entity.description,
                entity.physicalDeviceId,
                entity.ipAddress,
                entity.macAddress,
                entity.detectedAt,
                entity.resolved,
                entity.notes);
    }
}
