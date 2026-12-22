package com.gnm.service;

import com.gnm.auth.DynamicOidcTenantResolver;
import com.gnm.dto.SettingDto;
import com.gnm.model.GlobalSetting;
import com.gnm.model.SettingChangedEvent;
import com.gnm.notify.WebhookNotificationSink;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.net.InetAddress;
import java.util.List;
import java.util.Set;
import java.util.regex.Pattern;

@ApplicationScoped
public class SettingsService {

    private static final Pattern INTERFACE_NAME_PATTERN =
            Pattern.compile("^[a-zA-Z0-9._:-]{1,64}$");
    private static final Pattern CLAIM_PATH_PATTERN = Pattern.compile("^[a-zA-Z0-9._/-]{1,128}$");

    public static final Set<String> ALLOWED_KEYS =
            Set.of(
                    "APP_MODE",
                    "ENABLE_ACTIVE_SCANNING",
                    "DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD",
                    "gnm.listen.interface",
                    "gnm.subnet",
                    "gnm.setup.completed",
                    "oidc.enabled",
                    "oidc.authority.url",
                    "oidc.client.id",
                    "oidc.role.claim.path",
                    "vuln.sync.auto.enabled",
                    "vuln.sync.cron",
                    "vuln.sync.ecosystems",
                    "vuln.sync.auto.detect",
                    "retention.status_history.days",
                    "retention.correlation_event.days",
                    "retention.patch_job.days",
                    "retention.package_scan.days",
                    "retention.resolved_threat.days",
                    "retention.uptime_rollup.enabled",
                    "backup.schedule.enabled",
                    "backup.schedule.cron",
                    "backup.schedule.retain-count",
                    "notify.webhook.enabled",
                    "notify.webhook.url",
                    "notify.ntfy.enabled",
                    "notify.ntfy.url",
                    "notify.ntfy.topic");

    private final Event<SettingChangedEvent> settingChangedEvent;
    private final DynamicOidcTenantResolver oidcResolver;

    @Inject
    public SettingsService(
            Event<SettingChangedEvent> settingChangedEvent,
            DynamicOidcTenantResolver oidcResolver) {
        this.settingChangedEvent = settingChangedEvent;
        this.oidcResolver = oidcResolver;
    }

    public List<SettingDto> listAll() {
        return GlobalSetting.<GlobalSetting>listAll().stream()
                .map(s -> new SettingDto(s.key, s.value))
                .toList();
    }

    @Transactional
    public SettingDto updateSetting(String key, String rawValue) {
        if (key == null || !ALLOWED_KEYS.contains(key)) {
            throw new IllegalArgumentException("Unknown or read-only setting key: " + key);
        }
        String value = validateValue(key, rawValue);

        GlobalSetting setting = GlobalSetting.findById(key);
        if (setting == null) {
            setting = new GlobalSetting();
            setting.key = key;
        }
        setting.value = value;
        setting.persist();

        settingChangedEvent.fire(new SettingChangedEvent(key, value));
        return new SettingDto(setting.key, setting.value);
    }

    private String validateValue(String key, String rawValue) {
        String value = rawValue != null ? rawValue.trim() : "";
        return switch (key) {
            case "APP_MODE" -> {
                if (!"DISCOVERY".equals(value) && !"DETECTION".equals(value)) {
                    throw new IllegalArgumentException("APP_MODE must be DISCOVERY or DETECTION");
                }
                yield value;
            }
            case "ENABLE_ACTIVE_SCANNING",
                    "oidc.enabled",
                    "vuln.sync.auto.enabled",
                    "vuln.sync.auto.detect",
                    "retention.uptime_rollup.enabled",
                    "backup.schedule.enabled",
                    "notify.webhook.enabled",
                    "notify.ntfy.enabled",
                    "gnm.setup.completed" -> {
                if (!"true".equalsIgnoreCase(value) && !"false".equalsIgnoreCase(value)) {
                    throw new IllegalArgumentException(key + " must be 'true' or 'false'");
                }
                yield value.toLowerCase();
            }
            case "retention.status_history.days",
                    "retention.correlation_event.days",
                    "retention.patch_job.days",
                    "retention.package_scan.days",
                    "retention.resolved_threat.days" -> {
                int days;
                try {
                    days = Integer.parseInt(value);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(
                            key + " must be an integer between 1 and 3650");
                }
                if (days < 1 || days > 3650) {
                    throw new IllegalArgumentException(key + " must be between 1 and 3650");
                }
                yield String.valueOf(days);
            }
            case "backup.schedule.retain-count" -> {
                int count;
                try {
                    count = Integer.parseInt(value);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(
                            key + " must be an integer between 1 and 90");
                }
                if (count < 1 || count > 90) {
                    throw new IllegalArgumentException(key + " must be between 1 and 90");
                }
                yield String.valueOf(count);
            }
            case "backup.schedule.cron" -> {
                if (value.isBlank() || value.length() > 64 || hasControlChars(value)) {
                    throw new IllegalArgumentException("Invalid cron expression for " + key);
                }
                yield value;
            }
            case "DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD" -> {
                int threshold;
                try {
                    threshold = Integer.parseInt(value);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException(
                            key + " must be an integer between 1 and 1000");
                }
                if (threshold < 1 || threshold > 1000) {
                    throw new IllegalArgumentException(key + " must be between 1 and 1000");
                }
                yield String.valueOf(threshold);
            }
            case "gnm.listen.interface" -> {
                if (!value.isEmpty() && !INTERFACE_NAME_PATTERN.matcher(value).matches()) {
                    throw new IllegalArgumentException("Invalid network interface name");
                }
                yield value;
            }
            case "gnm.subnet" -> {
                validateSubnets(value);
                yield value;
            }
            case "oidc.authority.url" -> {
                if (!value.isEmpty()) {
                    DynamicOidcTenantResolver.validateAuthorityUrl(
                            value, oidcResolver.isAllowPrivateIssuer());
                }
                yield value;
            }
            case "oidc.client.id" -> {
                if (value.length() > 256 || hasControlChars(value)) {
                    throw new IllegalArgumentException("Invalid OIDC client ID");
                }
                yield value;
            }
            case "oidc.role.claim.path" -> {
                if (!value.isEmpty() && !CLAIM_PATH_PATTERN.matcher(value).matches()) {
                    throw new IllegalArgumentException("Invalid OIDC role claim path");
                }
                yield value;
            }
            case "notify.webhook.url", "notify.ntfy.url" -> {
                if (!value.isEmpty()) {
                    WebhookNotificationSink.validateUrl(value);
                }
                yield value;
            }
            case "notify.ntfy.topic" -> {
                if (!value.isEmpty() && !value.matches("^[a-zA-Z0-9._-]{1,128}$")) {
                    throw new IllegalArgumentException("Invalid ntfy topic");
                }
                yield value;
            }
            default -> {
                if (value.length() > 512 || hasControlChars(value)) {
                    throw new IllegalArgumentException("Invalid value for " + key);
                }
                yield value;
            }
        };
    }

    private static void validateSubnets(String raw) {
        if (raw.isEmpty()) {
            throw new IllegalArgumentException("gnm.subnet cannot be empty");
        }
        for (String part : raw.split(",")) {
            String cidr = part.trim();
            if (cidr.isEmpty()) {
                throw new IllegalArgumentException("Empty CIDR entry in gnm.subnet");
            }
            String ipPart = cidr;
            if (cidr.contains("/")) {
                String[] pieces = cidr.split("/", -1);
                if (pieces.length != 2) {
                    throw new IllegalArgumentException("Invalid CIDR syntax: " + cidr);
                }
                ipPart = pieces[0];
                int prefix;
                try {
                    prefix = Integer.parseInt(pieces[1]);
                } catch (NumberFormatException e) {
                    throw new IllegalArgumentException("Invalid CIDR prefix: " + cidr);
                }
                int maxBits = ipPart.contains(":") ? 128 : 32;
                if (prefix < 0 || prefix > maxBits) {
                    throw new IllegalArgumentException("CIDR prefix out of range: " + cidr);
                }
            }
            if (!isIpLiteral(ipPart)) {
                throw new IllegalArgumentException("Invalid IP address in gnm.subnet: " + ipPart);
            }
        }
    }

    private static boolean isIpLiteral(String ip) {
        try {
            // Restrict to numeric literals rather than DNS hostnames
            if (!ip.matches("^[0-9a-fA-F.:]+$")) {
                return false;
            }
            InetAddress.getByName(ip);
            return true;
        } catch (Exception e) {
            return false;
        }
    }

    private static boolean hasControlChars(String s) {
        return s.chars().anyMatch(c -> c < 0x20 || c == 0x7F);
    }
}
