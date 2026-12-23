package com.gnm.notify;

/** Pluggable outbound notification transport (webhook, ntfy, etc.). */
public interface NotificationSink {

    String name();

    boolean isEnabled();

    void send(NotificationMessage message) throws Exception;
}
