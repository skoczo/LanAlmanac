package com.gnm.fingerprint;

import static org.junit.jupiter.api.Assertions.*;

import com.gnm.fingerprint.probes.ProbeContext;
import com.gnm.model.*;
import com.gnm.model.enums.*;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class FingerprintEngineTest {

    @Inject FingerprintEngine engine;

    @BeforeEach
    @Transactional
    void cleanDatabase() {
        engine.setSkipActiveProbesForTest(true);
        // Clean out previous records to avoid test collisions
        NetworkSighting.deleteAll();
        NetworkIdentity.deleteAll();
        FingerprintVector.deleteAll();
        PhysicalDevice.deleteAll();
        ThreatEvent.deleteAll();
        GlobalSetting.deleteAll();
    }

    @AfterEach
    void restoreProbes() {
        engine.setSkipActiveProbesForTest(false);
    }

    @Test
    void testSightingCreatesNewDevice() {
        NetworkSighting sighting = new NetworkSighting();
        sighting.ipAddress = "192.168.1.105";
        sighting.macAddress = "00:11:22:33:44:55";
        sighting.source = "TEST_SOURCE";
        sighting.observedAt = Instant.now();
        sighting.rawMetadata = "{\"dhcpOption55\":\"1,3,6,15\",\"services\":[\"_airplay._tcp\"]}";

        engine.processSighting(sighting);

        // Assert device exists
        assertEquals(1, PhysicalDevice.count());
        PhysicalDevice dev = PhysicalDevice.findAll().firstResult();
        assertNotNull(dev);
        assertEquals("Discovered Host 192.168.1.105", dev.displayName);
        assertEquals(DeviceStatus.ONLINE, dev.status);

        // Assert identity is linked
        assertEquals(1, NetworkIdentity.count());
        NetworkIdentity id = NetworkIdentity.findAll().firstResult();
        assertNotNull(id);
        assertEquals("192.168.1.105", id.ipAddress);
        assertEquals("00:11:22:33:44:55", id.macAddress);
        assertEquals(dev.id, id.physicalDevice.id);

        // Assert fingerprint vector saved
        assertEquals(1, FingerprintVector.count());
        FingerprintVector f = FingerprintVector.findAll().firstResult();
        assertNotNull(f);
        assertEquals("1,3,6,15", f.dhcpOption55);
        assertTrue(f.mdnsServices.contains("_airplay._tcp"));
    }

    @Test
    void testRandomizedMacMergesToExistingDevice() {
        Instant past = Instant.now().minusSeconds(3600);

        // 1. Manually create an existing device profile in the database
        //    NOTE: Setup must be in a separate committed transaction so the engine's
        //    inner transaction (saveSightingInTransaction) can see the data.
        //    Both MACs are locally-administered (02:xx prefix) to simulate iOS/Android MAC
        // randomization.
        setupRandomizedMacTestDevice(past);

        // 2. Simulate sighting of the same device with a NEW randomized MAC and new IP
        //    Using 02:xx prefix = locally-administered (randomized) MAC
        NetworkSighting randomizedSighting = new NetworkSighting();
        randomizedSighting.ipAddress = "192.168.1.75"; // New DHCP IP lease
        randomizedSighting.macAddress =
                "02:44:55:66:77:88"; // New randomized locally-administered MAC
        randomizedSighting.source = "DHCP_SNIFF";
        randomizedSighting.observedAt = Instant.now();
        randomizedSighting.rawMetadata =
                "{\"dhcpOption55\":\"1,3,6,15,119,252\",\"services\":[\"_airplay._tcp\",\"_raop._tcp\"]}";

        // 3. Process sighting
        engine.processSighting(randomizedSighting);

        // 4. Assertions
        // No new device should have been created since it matched the existing one
        assertEquals(
                1,
                PhysicalDevice.count(),
                "Should merge into the existing device instead of creating a new one");

        // A new identity mapping should be created (total of 2 identities for the same device)
        assertEquals(2, NetworkIdentity.count());

        PhysicalDevice matchedDevice = PhysicalDevice.findAll().firstResult();
        assertNotNull(matchedDevice);

        // Check if both identities point to the same physical device ID
        List<NetworkIdentity> identities =
                NetworkIdentity.list("physicalDevice.id", matchedDevice.id);
        assertEquals(2, identities.size());

        boolean foundNewIdentity =
                identities.stream()
                        .anyMatch(
                                id ->
                                        id.ipAddress.equals("192.168.1.75")
                                                && id.macAddress.equals("02:44:55:66:77:88"));
        assertTrue(
                foundNewIdentity, "A new identity record should be linked to the existing device");

        // Assert current flags are updated correctly
        NetworkIdentity oldId =
                NetworkIdentity.find("ipAddress = ?1", "192.168.1.50").firstResult();
        NetworkIdentity newId =
                NetworkIdentity.find("ipAddress = ?1", "192.168.1.75").firstResult();

        assertNotNull(oldId);
        assertNotNull(newId);
        assertFalse(oldId.current, "Old identity should be marked as non-current");
        assertTrue(newId.current, "New identity should be marked as current");
    }

    @Transactional
    void setupRandomizedMacTestDevice(Instant past) {
        PhysicalDevice existingDevice = new PhysicalDevice();
        existingDevice.displayName = "Anna's iPhone";
        existingDevice.deviceType = DeviceType.PHONE;
        existingDevice.firstSeen = past;
        existingDevice.lastSeen = past;
        existingDevice.status = DeviceStatus.ONLINE;
        existingDevice.confidenceScore = 1.0;
        existingDevice.persist();

        FingerprintVector existingFingerprint = new FingerprintVector();
        existingFingerprint.physicalDevice = existingDevice;
        existingFingerprint.dhcpOption55 = "1,3,6,15,119,252";
        existingFingerprint.mdnsServices = List.of("_airplay._tcp", "_raop._tcp");
        existingFingerprint.capturedAt = past;
        existingFingerprint.persist();

        NetworkIdentity existingIdentity = new NetworkIdentity();
        existingIdentity.physicalDevice = existingDevice;
        existingIdentity.ipAddress = "192.168.1.50";
        existingIdentity.macAddress =
                "02:AA:BB:CC:11:22"; // Old locally-administered (randomized) MAC
        existingIdentity.firstSeen = past;
        existingIdentity.lastSeen = past;
        existingIdentity.current = true;
        existingIdentity.persist();
    }

    @Test
    void testSightingOnOldIdentityDeactivatesNewerIdentity() {
        Instant past = Instant.now().minusSeconds(3600);

        // NOTE: Setup must be committed before the engine processes the sighting.
        UUID[] ids = setupOldIdentityTestDevice(past);
        UUID idAId = ids[0];
        UUID idBId = ids[1];

        // Simulate sighting on the old IP (192.168.1.50) with its locally-administered MAC
        NetworkSighting oldIpSighting = new NetworkSighting();
        oldIpSighting.ipAddress = "192.168.1.50";
        oldIpSighting.macAddress = "02:AA:BB:CC:11:22"; // Must match the stored identity's MAC
        oldIpSighting.source = "ARP_CACHE_FALLBACK";
        oldIpSighting.observedAt = Instant.now();
        oldIpSighting.rawMetadata = "{}";

        engine.processSighting(oldIpSighting);

        // Fetch refreshed entities
        NetworkIdentity idA = NetworkIdentity.findById(idAId);
        NetworkIdentity idB = NetworkIdentity.findById(idBId);

        assertTrue(idA.current, "Sighted identity should become current");
        assertFalse(idB.current, "Other identity should be deactivated");
    }

    @Transactional
    UUID[] setupOldIdentityTestDevice(Instant past) {
        PhysicalDevice device = new PhysicalDevice();
        device.displayName = "Test Device";
        device.deviceType = DeviceType.PHONE;
        device.firstSeen = past;
        device.lastSeen = past;
        device.status = DeviceStatus.ONLINE;
        device.confidenceScore = 1.0;
        device.persist();

        FingerprintVector fingerprint = new FingerprintVector();
        fingerprint.physicalDevice = device;
        fingerprint.dhcpOption55 = "1,3,6,15,119,252";
        fingerprint.capturedAt = past;
        fingerprint.persist();

        // Identity A (old IP) starts as non-current — uses locally-administered MAC
        NetworkIdentity idA = new NetworkIdentity();
        idA.physicalDevice = device;
        idA.ipAddress = "192.168.1.50";
        idA.macAddress = "02:AA:BB:CC:11:22"; // Locally-administered MAC (randomized)
        idA.firstSeen = past;
        idA.lastSeen = past;
        idA.current = false;
        idA.persist();

        // Identity B (newer IP) starts as current — uses different locally-administered MAC
        NetworkIdentity idB = new NetworkIdentity();
        idB.physicalDevice = device;
        idB.ipAddress = "192.168.1.75";
        idB.macAddress =
                "02:44:55:66:77:88"; // Different locally-administered MAC (after randomization)
        idB.firstSeen = past;
        idB.lastSeen = past;
        idB.current = true;
        idB.persist();

        return new UUID[] {idA.id, idB.id};
    }

    @Test
    void testPlaceholderMacUnifiesToExistingIdentity() {
        Instant past = Instant.now().minusSeconds(3600);

        // NOTE: Setup must be committed before the engine processes the sighting.
        setupPlaceholderMacDevice(past);

        // 2. Simulate sighting of the same device with the REAL MAC
        NetworkSighting realMacSighting = new NetworkSighting();
        realMacSighting.ipAddress = "192.168.1.61";
        realMacSighting.macAddress = "E0:51:D8:15:55:AC";
        realMacSighting.source = "TEST_SOURCE";
        realMacSighting.observedAt = Instant.now();

        engine.processSighting(realMacSighting);

        // Assert no new device was created
        assertEquals(1, PhysicalDevice.count());
        PhysicalDevice dev = PhysicalDevice.findAll().firstResult();
        assertEquals("Placeholder Device", dev.displayName);

        // Assert identity was upgraded in place
        assertEquals(1, NetworkIdentity.count());
        NetworkIdentity upgradedId = NetworkIdentity.findAll().firstResult();
        assertEquals("192.168.1.61", upgradedId.ipAddress);
        assertEquals("E0:51:D8:15:55:AC", upgradedId.macAddress); // Unified!
    }

    @Transactional
    void setupPlaceholderMacDevice(Instant past) {
        PhysicalDevice existingDevice = new PhysicalDevice();
        existingDevice.displayName = "Placeholder Device";
        existingDevice.deviceType = DeviceType.IOT;
        existingDevice.firstSeen = past;
        existingDevice.lastSeen = past;
        existingDevice.status = DeviceStatus.ONLINE;
        existingDevice.confidenceScore = 1.0;
        existingDevice.persist();

        NetworkIdentity existingIdentity = new NetworkIdentity();
        existingIdentity.physicalDevice = existingDevice;
        existingIdentity.ipAddress = "192.168.1.61";
        existingIdentity.macAddress = "00:00:00:00:00:00"; // Placeholder MAC
        existingIdentity.firstSeen = past;
        existingIdentity.lastSeen = past;
        existingIdentity.current = true;
        existingIdentity.persist();
    }

    @Test
    void testSpoofingRejected() {
        Instant past = Instant.now().minusSeconds(3600);

        // 1. Set up a device with a hostname and specific fingerprint
        setupSpoofTestDevice(past);

        // 2. Simulate a rogue sighting spoofing the hostname but having mismatching fingerprint
        // options
        NetworkSighting spoofSighting = new NetworkSighting();
        spoofSighting.ipAddress = "192.168.1.88";
        spoofSighting.macAddress = "02:99:88:77:66:55"; // Local MAC
        spoofSighting.source = "DHCP_SNIFF";
        spoofSighting.observedAt = Instant.now();
        spoofSighting.rawMetadata =
                "{\"host\":\"annas-iphone\",\"dhcpOption55\":\"99,98,97\"}"; // Mismatch Option 55

        // 3. Process sighting
        engine.processSighting(spoofSighting);

        // 4. Assertions: since fingerprints mismatched, it should NOT merge (should create a new
        // device)
        assertEquals(
                2,
                PhysicalDevice.count(),
                "Spoofed hostname should not be merged due to mismatching DHCP option");
    }

    @Transactional
    void setupSpoofTestDevice(Instant past) {
        PhysicalDevice existingDevice = new PhysicalDevice();
        existingDevice.displayName = "Anna's iPhone";
        existingDevice.deviceType = DeviceType.PHONE;
        existingDevice.firstSeen = past;
        existingDevice.lastSeen = past;
        existingDevice.status = DeviceStatus.ONLINE;
        existingDevice.confidenceScore = 1.0;
        existingDevice.persist();

        FingerprintVector existingFingerprint = new FingerprintVector();
        existingFingerprint.physicalDevice = existingDevice;
        existingFingerprint.dhcpOption55 = "1,3,6,15";
        existingFingerprint.hostname = "annas-iphone";
        existingFingerprint.capturedAt = past;
        existingFingerprint.persist();

        NetworkIdentity existingIdentity = new NetworkIdentity();
        existingIdentity.physicalDevice = existingDevice;
        existingIdentity.ipAddress = "192.168.1.50";
        existingIdentity.macAddress = "02:AA:BB:CC:11:22";
        existingIdentity.firstSeen = past;
        existingIdentity.lastSeen = past;
        existingIdentity.current = true;
        existingIdentity.persist();
    }

    @Test
    void testProbeContextThrowsExceptionWhenOverwritingHostname() {
        ProbeContext context = new ProbeContext("192.168.1.100", new FingerprintVector());
        context.setResolvedHostname("first-resolved-host");
        assertEquals("first-resolved-host", context.getResolvedHostname());

        assertThrows(
                IllegalStateException.class,
                () -> {
                    context.setResolvedHostname("second-resolved-host");
                });
    }

    @Test
    void testEmptySignalKnownDeviceFastPathUpdatesLastSeenAndStatus() {
        Instant past = Instant.now().minusSeconds(600);
        UUID deviceId = setupOfflineKnownDevice(past);

        NetworkSighting passiveSighting = new NetworkSighting();
        passiveSighting.ipAddress = "192.168.1.120";
        passiveSighting.macAddress = "AA:BB:CC:DD:EE:01";
        passiveSighting.source = "BPF_PASSIVE";
        passiveSighting.observedAt = Instant.now();
        passiveSighting.rawMetadata = null;

        engine.processSighting(passiveSighting);

        PhysicalDevice updated = PhysicalDevice.findById(deviceId);
        assertNotNull(updated);
        assertEquals(DeviceStatus.ONLINE, updated.status);
        assertTrue(updated.lastSeen.isAfter(past));

        FingerprintVector vector =
                FingerprintVector.find("physicalDevice.id = ?1", deviceId).firstResult();
        assertNotNull(vector);
        assertEquals("1,3,6,15", vector.dhcpOption55);
    }

    @Transactional
    UUID setupOfflineKnownDevice(Instant past) {
        PhysicalDevice dev = new PhysicalDevice();
        dev.displayName = "Known Quiet Host";
        dev.deviceType = DeviceType.SERVER;
        dev.firstSeen = past;
        dev.lastSeen = past;
        dev.status = DeviceStatus.OFFLINE;
        dev.consecutiveMissedProbes = 5;
        dev.persist();

        FingerprintVector vec = new FingerprintVector();
        vec.physicalDevice = dev;
        vec.dhcpOption55 = "1,3,6,15";
        vec.capturedAt = past;
        vec.persist();

        NetworkIdentity id = new NetworkIdentity();
        id.physicalDevice = dev;
        id.ipAddress = "192.168.1.120";
        id.macAddress = "AA:BB:CC:DD:EE:01";
        id.firstSeen = past;
        id.lastSeen = past;
        id.current = true;
        id.persist();

        return dev.id;
    }
}
