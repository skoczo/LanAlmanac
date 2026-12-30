package com.gnm.fingerprint;

import static org.junit.jupiter.api.Assertions.*;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkSighting;
import com.gnm.model.PhysicalDevice;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class MacVendorLookupAndEvidenceTest {

    private static final ObjectMapper MAPPER = new ObjectMapper();

    @Test
    void resolvesKnownOuiVendorsFromOfflineDatabase() {
        assertEquals(
                "Sony Interactive Entertainment",
                MacVendorLookup.lookupVendor("78:C8:81:FC:32:53").orElse(null));
        assertEquals(
                "Proxmox Server Solutions GmbH",
                MacVendorLookup.lookupVendor("BC:24:11:BA:36:69").orElse(null));
        assertEquals(
                "Shenzhen Kean Digital",
                MacVendorLookup.lookupVendor("D0:3B:F4:06:35:15").orElse(null));
        assertEquals("Microsoft", MacVendorLookup.lookupVendor("7C:1E:52:63:4B:90").orElse(null));
        assertTrue(MacVendorLookup.lookupVendor("00:00:00:00:00:00").isEmpty());
        assertTrue(MacVendorLookup.lookupVendor(null).isEmpty());
    }

    @Test
    void detectsLocallyAdministeredRandomizedMacs() {
        assertTrue(MacVendorLookup.isLocallyAdministered("DA:A1:19:11:22:33"));
        assertTrue(MacVendorLookup.isLocallyAdministered("02:42:AC:11:00:02"));
        assertFalse(MacVendorLookup.isLocallyAdministered("78:C8:81:FC:32:53"));
        assertFalse(MacVendorLookup.isLocallyAdministered("00:00:00:00:00:00"));
        assertFalse(MacVendorLookup.isLocallyAdministered("01:00:5E:00:00:FB")); // multicast
    }

    @Test
    void mergesForensicEvidenceAcrossMultipleSightings() throws Exception {
        NetworkSighting s1 = new NetworkSighting();
        s1.ipAddress = "192.168.1.118";
        s1.macAddress = "7C:1E:52:63:4B:90";
        s1.source = "PASSIVE_ARP";

        FingerprintVector v1 = new FingerprintVector();
        v1.dhcpOption60 = "MSFT 5.0";
        v1.openPorts = List.of(3074);

        PhysicalDevice closest = new PhysicalDevice();
        closest.id = UUID.randomUUID();
        closest.displayName = "Living Room Xbox";

        String first = ThreatEvidenceBuilder.mergeEvidence(null, s1, v1, null, closest, 0.62);

        NetworkSighting s2 = new NetworkSighting();
        s2.ipAddress = "192.168.1.119";
        s2.macAddress = "7C:1E:52:63:4B:90";
        s2.source = "MDNS_SNIFF";

        FingerprintVector v2 = new FingerprintVector();
        v2.openPorts = List.of(80, 3074);
        v2.ssdpUsn = "uuid:xbox-1234";

        String merged =
                ThreatEvidenceBuilder.mergeEvidence(first, s2, v2, "XboxUpnp/0.1", closest, 0.50);

        JsonNode node = MAPPER.readTree(merged);
        assertEquals(2, node.get("sources").size());
        assertEquals(2, node.get("seenIps").size());
        assertEquals("MSFT 5.0", node.get("dhcpOption60").asText());
        assertEquals("uuid:xbox-1234", node.get("ssdpUsn").asText());
        assertEquals("XboxUpnp/0.1", node.get("hostnames").get(0).asText());
        assertEquals(2, node.get("openPorts").size());
        assertEquals(80, node.get("openPorts").get(0).asInt());
        assertEquals(3074, node.get("openPorts").get(1).asInt());
        assertEquals("Living Room Xbox", node.get("closestDeviceName").asText());
        assertEquals(0.62, node.get("closestMatchScore").asDouble(), 0.001);
    }
}
