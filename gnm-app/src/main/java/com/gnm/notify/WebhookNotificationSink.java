package com.gnm.notify;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.model.GlobalSetting;
import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;

/** Generic HTTP JSON webhook notification sink configured via GUI settings. */
@ApplicationScoped
public class WebhookNotificationSink implements NotificationSink {

    private static final ObjectMapper MAPPER = new ObjectMapper();
    private static final HttpClient CLIENT =
            HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private final boolean overrideMode;
    private final boolean overrideEnabled;
    private final String overrideUrl;

    public WebhookNotificationSink() {
        this.overrideMode = false;
        this.overrideEnabled = false;
        this.overrideUrl = "";
    }

    public WebhookNotificationSink(boolean enabled, String url) {
        if (url != null && !url.isBlank()) {
            validateUrl(url);
        }
        this.overrideMode = true;
        this.overrideEnabled = enabled;
        this.overrideUrl = url != null ? url.trim() : "";
    }

    public static void validateUrl(String url) {
        if (url == null || url.isBlank() || url.length() > 512) {
            throw new IllegalArgumentException(
                    "Notification URL must be non-empty and <= 512 chars");
        }
        if (url.chars().anyMatch(c -> c < 0x20 || c == 0x7F)) {
            throw new IllegalArgumentException(
                    "Notification URL contains invalid control characters");
        }
        URI uri;
        try {
            uri = URI.create(url.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Malformed notification URL");
        }
        String scheme = uri.getScheme() != null ? uri.getScheme().toLowerCase() : "";
        if (!"http".equals(scheme) && !"https".equals(scheme)) {
            throw new IllegalArgumentException("Notification URL must use http:// or https://");
        }
        if (uri.getHost() == null || uri.getHost().isBlank()) {
            throw new IllegalArgumentException("Notification URL must include a host");
        }
    }

    @Override
    public String name() {
        return "webhook";
    }

    @Override
    public boolean isEnabled() {
        if (overrideMode) {
            return overrideEnabled && !overrideUrl.isBlank();
        }
        return "true".equalsIgnoreCase(readSetting("notify.webhook.enabled"))
                && !readSetting("notify.webhook.url").isBlank();
    }

    @Override
    public void send(NotificationMessage message) throws Exception {
        String targetUrl = overrideMode ? overrideUrl : readSetting("notify.webhook.url");
        validateUrl(targetUrl);

        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("eventType", message.eventType());
        payload.put("severity", message.severity());
        payload.put("title", message.title());
        payload.put("message", message.message());
        payload.put("deviceId", message.deviceId());
        payload.put("timestamp", message.timestamp() != null ? message.timestamp().toString() : "");

        byte[] body = MAPPER.writeValueAsBytes(payload);
        HttpRequest req =
                HttpRequest.newBuilder()
                        .uri(URI.create(targetUrl))
                        .timeout(Duration.ofSeconds(5))
                        .header("Content-Type", "application/json")
                        .POST(HttpRequest.BodyPublishers.ofByteArray(body))
                        .build();
        HttpResponse<String> resp =
                CLIENT.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IOException("Webhook returned HTTP " + resp.statusCode());
        }
    }

    private static String readSetting(String key) {
        try {
            GlobalSetting s = GlobalSetting.findById(key);
            return s != null && s.value != null ? s.value.trim() : "";
        } catch (Exception e) {
            return "";
        }
    }
}
