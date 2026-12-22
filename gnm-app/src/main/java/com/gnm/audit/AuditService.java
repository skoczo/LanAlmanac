package com.gnm.audit;

import com.fasterxml.jackson.databind.ObjectMapper;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.security.identity.SecurityIdentity;
import io.vertx.core.http.HttpServerRequest;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Clock;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Pattern;
import org.jboss.logging.Logger;
import org.jboss.logging.MDC;

/**
 * Records tamper-resistant, secret-redacted security and operational audit events in its own
 * independent transaction so DENIED and ERROR outcomes are always persisted.
 */
@ApplicationScoped
public class AuditService {

    private static final Logger LOG = Logger.getLogger(AuditService.class);
    private static final Pattern SENSITIVE_KEY_PATTERN =
            Pattern.compile(
                    ".*(password|passcode|secret|token|private|payload|credential_value|kek|master_key).*",
                    Pattern.CASE_INSENSITIVE);
    private static final Set<String> SAFE_TOKEN_KEYS = Set.of("tokenVersion");

    private final ObjectMapper objectMapper;
    private final Clock clock;
    private final SecurityIdentity securityIdentity;

    @Inject
    public AuditService(ObjectMapper objectMapper, Clock clock, SecurityIdentity securityIdentity) {
        this.objectMapper = objectMapper;
        this.clock = clock;
        this.securityIdentity = securityIdentity;
    }

    public void recordSuccess(
            String action,
            String targetType,
            String targetId,
            Map<String, Object> details,
            HttpServerRequest request) {
        recordFromHttp(null, action, targetType, targetId, "SUCCESS", null, details, request);
    }

    public void recordFailure(
            String actorOverride,
            String action,
            String targetType,
            String targetId,
            String outcome,
            String errorCode,
            Map<String, Object> details,
            HttpServerRequest request) {
        recordFromHttp(
                actorOverride, action, targetType, targetId, outcome, errorCode, details, request);
    }

    public void recordFromHttp(
            String actorOverride,
            String action,
            String targetType,
            String targetId,
            String outcome,
            String errorCode,
            Map<String, Object> details,
            HttpServerRequest request) {
        String actor = resolveActor(actorOverride);
        String roles = resolveRoles();
        String sourceIp = extractIp(request);
        Object reqIdObj = MDC.get("requestId");
        String requestId = reqIdObj != null ? String.valueOf(reqIdObj) : null;
        persistInNewTx(
                actor,
                roles,
                sourceIp,
                requestId,
                action,
                targetType,
                targetId,
                outcome,
                errorCode,
                details);
    }

    public void recordSystem(
            String actor,
            String action,
            String targetType,
            String targetId,
            String outcome,
            String errorCode,
            Map<String, Object> details) {
        persistInNewTx(
                actor != null && !actor.isBlank() ? actor : "system",
                "SYSTEM",
                "local",
                null,
                action,
                targetType,
                targetId,
                outcome,
                errorCode,
                details);
    }

    private void persistInNewTx(
            String actor,
            String roles,
            String sourceIp,
            String requestId,
            String action,
            String targetType,
            String targetId,
            String outcome,
            String errorCode,
            Map<String, Object> details) {
        try {
            String serializedDetails = serializeRedacted(details);
            Instant now = clock != null ? clock.instant() : Instant.now();
            QuarkusTransaction.requiringNew()
                    .run(
                            () -> {
                                AuditEvent event = new AuditEvent();
                                event.at = now;
                                event.actor = truncate(actor, 128, "anonymous");
                                event.actorRoles = truncate(roles, 256, "");
                                event.sourceIp = truncate(sourceIp, 64, "unknown");
                                event.requestId = truncate(requestId, 64, null);
                                event.action = truncate(action, 64, "UNKNOWN");
                                event.targetType = truncate(targetType, 64, null);
                                event.targetId = truncate(targetId, 128, null);
                                event.outcome = truncate(outcome, 16, "SUCCESS");
                                event.errorCode = truncate(errorCode, 64, null);
                                event.details = serializedDetails;
                                event.persist();
                            });
        } catch (Exception e) {
            LOG.errorf(
                    e,
                    "Failed persisting audit event action=%s actor=%s outcome=%s",
                    action,
                    actor,
                    outcome);
        }
    }

    private String resolveActor(String actorOverride) {
        if (actorOverride != null && !actorOverride.isBlank()) {
            return actorOverride.trim();
        }
        if (securityIdentity != null
                && !securityIdentity.isAnonymous()
                && securityIdentity.getPrincipal() != null
                && securityIdentity.getPrincipal().getName() != null) {
            return securityIdentity.getPrincipal().getName();
        }
        return "anonymous";
    }

    private String resolveRoles() {
        if (securityIdentity == null || securityIdentity.getRoles() == null) {
            return "";
        }
        return String.join(",", securityIdentity.getRoles().stream().sorted().toList());
    }

    private static String extractIp(HttpServerRequest request) {
        if (request == null || request.remoteAddress() == null) {
            return "unknown";
        }
        return request.remoteAddress().hostAddress();
    }

    private String serializeRedacted(Map<String, Object> raw) {
        if (raw == null || raw.isEmpty()) {
            return null;
        }
        try {
            return objectMapper.writeValueAsString(redactMap(raw));
        } catch (Exception e) {
            return "{}";
        }
    }

    public static Map<String, Object> redactMap(Map<?, ?> input) {
        Map<String, Object> out = new LinkedHashMap<>();
        if (input == null) {
            return out;
        }
        for (Map.Entry<?, ?> entry : input.entrySet()) {
            String key = String.valueOf(entry.getKey());
            Object val = entry.getValue();
            if (!SAFE_TOKEN_KEYS.contains(key)
                    && (SENSITIVE_KEY_PATTERN.matcher(key).matches()
                            || key.toLowerCase(Locale.ROOT).endsWith("key"))) {
                out.put(key, "[REDACTED]");
            } else if (val instanceof Map<?, ?> nested) {
                out.put(key, redactMap(nested));
            } else {
                out.put(key, val);
            }
        }
        return out;
    }

    private static String truncate(String val, int maxLen, String fallback) {
        if (val == null) {
            return fallback;
        }
        return val.length() <= maxLen ? val : val.substring(0, maxLen);
    }
}
