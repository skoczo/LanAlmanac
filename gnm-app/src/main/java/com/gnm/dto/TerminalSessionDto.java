package com.gnm.dto;

import java.time.Instant;
import java.util.UUID;

public record TerminalSessionDto(
        String id,
        UUID deviceId,
        UUID credentialId,
        String username,
        String ipAddress,
        int port,
        Instant createdAt,
        Instant lastActiveAt,
        boolean attached) {}
