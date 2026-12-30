package com.gnm.dto;

import com.gnm.fingerprint.MacVendorLookup;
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
        String notes,
        String macVendor,
        boolean macRandomized,
        Instant firstSeenAt,
        int sightingCount,
        String evidence) {

    public static ThreatEventDto fromEntity(ThreatEvent entity) {
        if (entity == null) {
            return null;
        }
        String vendor = entity.macVendor;
        if ((vendor == null || vendor.isBlank()) && entity.macAddress != null) {
            vendor = MacVendorLookup.lookupVendor(entity.macAddress).orElse(null);
        }
        boolean randomized =
                entity.macRandomized
                        || (entity.macAddress != null
                                && MacVendorLookup.isLocallyAdministered(entity.macAddress));
        Instant firstSeen = entity.firstSeenAt != null ? entity.firstSeenAt : entity.detectedAt;
        int count = Math.max(1, entity.sightingCount);
        return new ThreatEventDto(
                entity.id,
                entity.severity,
                entity.description,
                entity.physicalDeviceId,
                entity.ipAddress,
                entity.macAddress,
                entity.detectedAt,
                entity.resolved,
                entity.notes,
                vendor,
                randomized,
                firstSeen,
                count,
                entity.evidence);
    }
}
