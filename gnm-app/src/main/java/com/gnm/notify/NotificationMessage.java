package com.gnm.notify;

import java.time.Instant;

/** Normalized alert payload dispatched to external notification sinks. */
public record NotificationMessage(
        String eventType,
        String severity,
        String title,
        String message,
        String deviceId,
        Instant timestamp) {}
