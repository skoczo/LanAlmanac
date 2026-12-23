package com.gnm.notify;

import com.gnm.model.GlobalSetting;
import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.time.Duration;

/** ntfy push notification sink configured via GUI settings. */
@ApplicationScoped
public class NtfyNotificationSink implements NotificationSink {

    private static final HttpClient CLIENT =
            HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();

    private final boolean overrideMode;
    private final boolean overrideEnabled;
    private final String overrideBaseUrl;
    private final String overrideTopic;

    public NtfyNotificationSink() {
        this.overrideMode = false;
        this.overrideEnabled = false;
        this.overrideBaseUrl = "";
        this.overrideTopic = "";
    }

    public NtfyNotificationSink(boolean enabled, String baseUrl, String topic) {
        if (baseUrl != null && !baseUrl.isBlank()) {
            WebhookNotificationSink.validateUrl(baseUrl);
        }
        this.overrideMode = true;
        this.overrideEnabled = enabled;
        this.overrideBaseUrl = baseUrl != null ? baseUrl.trim() : "";
        this.overrideTopic = topic != null ? topic.trim() : "";
    }

    @Override
    public String name() {
        return "ntfy";
    }

    @Override
    public boolean isEnabled() {
        if (overrideMode) {
            return overrideEnabled && !overrideBaseUrl.isBlank() && !overrideTopic.isBlank();
        }
        return "true".equalsIgnoreCase(readSetting("notify.ntfy.enabled"))
                && !readSetting("notify.ntfy.url").isBlank()
                && !readSetting("notify.ntfy.topic").isBlank();
    }

    @Override
    public void send(NotificationMessage message) throws Exception {
        String baseUrl = overrideMode ? overrideBaseUrl : readSetting("notify.ntfy.url");
        String topic = overrideMode ? overrideTopic : readSetting("notify.ntfy.topic");
        WebhookNotificationSink.validateUrl(baseUrl);
        if (topic == null || topic.isBlank()) {
            throw new IllegalArgumentException("ntfy topic is required");
        }
        String normalizedBase =
                baseUrl.endsWith("/") ? baseUrl.substring(0, baseUrl.length() - 1) : baseUrl;
        String encodedTopic = URLEncoder.encode(topic.trim(), StandardCharsets.UTF_8);
        String priority =
                ("HIGH".equalsIgnoreCase(message.severity())
                                || "CRITICAL".equalsIgnoreCase(message.severity()))
                        ? "high"
                        : "default";

        HttpRequest req =
                HttpRequest.newBuilder()
                        .uri(URI.create(normalizedBase + "/" + encodedTopic))
                        .timeout(Duration.ofSeconds(5))
                        .header(
                                "Title",
                                message.title() != null ? message.title() : "LanAlmanac Alert")
                        .header("Priority", priority)
                        .POST(
                                HttpRequest.BodyPublishers.ofString(
                                        message.message() != null ? message.message() : "",
                                        StandardCharsets.UTF_8))
                        .build();
        HttpResponse<String> resp =
                CLIENT.send(req, HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
        if (resp.statusCode() < 200 || resp.statusCode() >= 300) {
            throw new IOException("ntfy returned HTTP " + resp.statusCode());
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
