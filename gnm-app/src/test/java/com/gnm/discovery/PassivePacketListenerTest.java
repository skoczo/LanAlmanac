package com.gnm.discovery;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;

import com.gnm.model.SettingChangedEvent;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import org.junit.jupiter.api.Test;

@QuarkusTest
class PassivePacketListenerTest {

    @Inject PassivePacketListener listener;

    @Test
    void testStartStopAndSettingChanged() {
        assertDoesNotThrow(() -> listener.startAsync());
        assertDoesNotThrow(() -> listener.startCapture());
        assertDoesNotThrow(
                () ->
                        listener.onSettingChanged(
                                new SettingChangedEvent("gnm.listen.interface", "eth0")));
        assertDoesNotThrow(() -> listener.stop());
    }

    @Test
    void testArpProbeFallbacksWhenCaptureDisabled() {
        assertFalse(listener.isCapturing());
        assertFalse(listener.enqueueArpProbe(null));
        assertFalse(listener.enqueueArpProbe(""));
        assertFalse(listener.enqueueArpProbe("127.0.0.1"));
        assertFalse(listener.enqueueArpProbe("192.168.1.50"));
        assertFalse(listener.probeArpAndAwait("192.168.1.50", 50));
        assertNotNull(listener.drainRecentArpResponders());
        assertNotNull(listener.getLocalIpAddresses());
    }
}
