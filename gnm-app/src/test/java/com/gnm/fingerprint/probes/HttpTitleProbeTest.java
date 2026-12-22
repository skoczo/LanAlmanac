package com.gnm.fingerprint.probes;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

class HttpTitleProbeTest {
    @Test
    void extractsFirstCompleteTitleIgnoringTagCase() {
        assertEquals(
                "Device\n Console",
                HttpTitleProbe.extractTitle(
                        "<HTML><TITLE> Device\n Console </tItLe><title>Other</title></HTML>"));
    }

    @Test
    void ignoresMissingAndUnterminatedTitles() {
        assertEquals("", HttpTitleProbe.extractTitle("<body>No title</body>"));
        assertEquals("", HttpTitleProbe.extractTitle("<title>Device".repeat(600)));
    }
}
