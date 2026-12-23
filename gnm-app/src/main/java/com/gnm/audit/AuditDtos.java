package com.gnm.audit;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

/** Read-only DTOs for querying {@link AuditEvent} records via REST. */
public final class AuditDtos {

    private AuditDtos() {}

    public record AuditEventDto(
            UUID id,
            Instant at,
            String actor,
            String actorRoles,
            String sourceIp,
            String requestId,
            String action,
            String targetType,
            String targetId,
            String outcome,
            String errorCode,
            String details) {

        public static AuditEventDto fromEntity(AuditEvent event) {
            return new AuditEventDto(
                    event.id,
                    event.at,
                    event.actor,
                    event.actorRoles,
                    event.sourceIp,
                    event.requestId,
                    event.action,
                    event.targetType,
                    event.targetId,
                    event.outcome,
                    event.errorCode,
                    event.details);
        }
    }

    public record AuditEventPageDto(List<AuditEventDto> items, int page, int size, long total) {}
}
