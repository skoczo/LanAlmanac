package com.gnm.fingerprint;

import static org.junit.jupiter.api.Assertions.*;

import com.gnm.model.*;
import com.gnm.model.enums.DeviceStatus;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class DeviceIdentityManagerTest {

    @Inject DeviceIdentityManager identityManager;

    @BeforeEach
    @Transactional
    void setup() {
        NetworkSighting.deleteAll();
        FingerprintCorrelationEvent.deleteAll();
        NetworkService.deleteAll();
        NetworkIdentity.deleteAll();
        DeviceStatusHistory.deleteAll();
        FingerprintVector.deleteAll();
        PhysicalDevice.deleteAll();
        ThreatEvent.deleteAll();
        GlobalSetting.deleteAll();
    }

    @Test
    @Transactional
    void testSaveSightingCreatesNewDevice() {
        NetworkSighting sighting = new NetworkSighting();
        sighting.ipAddress = "192.168.10.100";
        sighting.macAddress = "00:11:22:33:44:55";
        sighting.source = "MANUAL_DISCOVERY";
        sighting.observedAt = Instant.now();

        FingerprintVector candidate = new FingerprintVector();
        candidate.openPorts = List.of(22, 80);
        candidate.hostname = "webserver.local";

        identityManager.saveSightingInTransaction(sighting, candidate, "webserver.local");

        PhysicalDevice dev = PhysicalDevice.find("displayName", "webserver.local").firstResult();
        assertNotNull(dev);
        assertEquals(DeviceStatus.ONLINE, dev.status);

        // Verify services auto-created for ports 22 and 80
        List<NetworkService> services = NetworkService.list("physicalDevice.id", dev.id);
        assertFalse(services.isEmpty());
        assertTrue(services.stream().anyMatch(s -> s.port == 22 && "SSH".equals(s.serviceType)));
        assertTrue(services.stream().anyMatch(s -> s.port == 80 && "HTTP".equals(s.serviceType)));
    }

    @Test
    @Transactional
    void testIpUniquenessEnforcement() {
        // Device 1 on 192.168.10.50
        NetworkSighting sighting1 = new NetworkSighting();
        sighting1.ipAddress = "192.168.10.50";
        sighting1.macAddress = "AA:BB:CC:11:22:33";
        sighting1.source = "MANUAL_DISCOVERY";
        sighting1.observedAt = Instant.now();
        identityManager.saveSightingInTransaction(sighting1, new FingerprintVector(), "host1");

        // Device 2 claims 192.168.10.50 (IP takeover)
        NetworkSighting sighting2 = new NetworkSighting();
        sighting2.ipAddress = "192.168.10.50";
        sighting2.macAddress = "DD:EE:FF:44:55:66";
        sighting2.source = "MANUAL_DISCOVERY";
        sighting2.observedAt = Instant.now();
        identityManager.saveSightingInTransaction(sighting2, new FingerprintVector(), "host2");

        // Verify only Device 2's identity has current = true for 192.168.10.50
        List<NetworkIdentity> activeOnIp =
                NetworkIdentity.find("ipAddress = '192.168.10.50' and current = true").list();
        assertEquals(1, activeOnIp.size());
        assertEquals("DD:EE:FF:44:55:66", activeOnIp.get(0).macAddress);
    }

    @Test
    void testDetectionModeGeneratesThreat() {
        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            GlobalSetting mode = new GlobalSetting();
                            mode.key = "APP_MODE";
                            mode.value = "DETECTION";
                            mode.persist();
                        });

        NetworkSighting sighting = new NetworkSighting();
        sighting.ipAddress = "192.168.10.99";
        sighting.macAddress = "11:22:33:44:55:66";
        sighting.source = "DHCP_SNIFF";
        sighting.observedAt = Instant.now();

        identityManager.saveSightingInTransaction(sighting, new FingerprintVector(), "rogue-host");

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            // Device should NOT be created in detection mode
                            assertEquals(0, PhysicalDevice.count());

                            // ThreatEvent should be created
                            assertEquals(1, ThreatEvent.count());
                            ThreatEvent threat = ThreatEvent.findAll().firstResult();
                            assertEquals("192.168.10.99", threat.ipAddress);
                            assertEquals("CRITICAL", threat.severity);
                        });
    }

    @Test
    void testSharedProxyMacAutoSplitsSimultaneousIpsAndPreventsFutureMerges() {
        String repeaterMac = "EA:DE:27:FD:2C:F6";
        Instant now = Instant.now();

        // Simulate existing DB state where OpenWrt (.215) and two cameras (.213, .217) were
        // previously merged onto a single PhysicalDevice behind an OpenWrt relayd bridge.
        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            PhysicalDevice merged = new PhysicalDevice();
                            merged.displayName = "kamera - kurnik";
                            merged.status = DeviceStatus.ONLINE;
                            merged.firstSeen = now.minusSeconds(3600);
                            merged.lastSeen = now.minusSeconds(2);
                            merged.persist();

                            NetworkIdentity cam1 = new NetworkIdentity();
                            cam1.physicalDevice = merged;
                            cam1.ipAddress = "192.168.1.213";
                            cam1.macAddress = repeaterMac;
                            cam1.firstSeen = now.minusSeconds(3600);
                            cam1.lastSeen = now.minusSeconds(2);
                            cam1.current = true;
                            cam1.persist();

                            NetworkIdentity openwrt = new NetworkIdentity();
                            openwrt.physicalDevice = merged;
                            openwrt.ipAddress = "192.168.1.215";
                            openwrt.macAddress = repeaterMac;
                            openwrt.hostname = "OpenWrt";
                            openwrt.firstSeen = now.minusSeconds(3600);
                            openwrt.lastSeen = now.minusSeconds(3);
                            openwrt.current = false;
                            openwrt.persist();

                            NetworkIdentity cam2 = new NetworkIdentity();
                            cam2.physicalDevice = merged;
                            cam2.ipAddress = "192.168.1.217";
                            cam2.macAddress = repeaterMac;
                            cam2.firstSeen = now.minusSeconds(3600);
                            cam2.lastSeen = now.minusSeconds(4);
                            cam2.current = false;
                            cam2.persist();
                        });

        // Sightings arrive for .215 (OpenWrt) and .217 while .213 is simultaneously active
        NetworkSighting s215 = new NetworkSighting();
        s215.ipAddress = "192.168.1.215";
        s215.macAddress = repeaterMac;
        s215.source = "PASSIVE_ARP";
        s215.observedAt = now;
        identityManager.saveSightingInTransaction(s215, new FingerprintVector(), "OpenWrt");

        NetworkSighting s217 = new NetworkSighting();
        s217.ipAddress = "192.168.1.217";
        s217.macAddress = repeaterMac;
        s217.source = "PASSIVE_ARP";
        s217.observedAt = now.plusSeconds(1);
        identityManager.saveSightingInTransaction(s217, new FingerprintVector(), null);

        // A brand-new 4th device (.219) appears behind the same repeater MAC
        NetworkSighting s219 = new NetworkSighting();
        s219.ipAddress = "192.168.1.219";
        s219.macAddress = repeaterMac;
        s219.source = "MANUAL_DISCOVERY";
        s219.observedAt = now.plusSeconds(2);
        identityManager.saveSightingInTransaction(s219, new FingerprintVector(), "cam-4");

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            assertEquals(4, PhysicalDevice.count());
                            List<NetworkIdentity> activeIds =
                                    NetworkIdentity.find("current = true").list();
                            assertEquals(4, activeIds.size());
                            assertEquals(
                                    4,
                                    activeIds.stream()
                                            .map(id -> id.physicalDevice.id)
                                            .distinct()
                                            .count());

                            PhysicalDevice openwrtDev =
                                    PhysicalDevice.find("displayName", "OpenWrt").firstResult();
                            assertNotNull(openwrtDev);
                            NetworkIdentity openwrtId =
                                    NetworkIdentity.find(
                                                    "physicalDevice.id = ?1 and current = true",
                                                    openwrtDev.id)
                                            .firstResult();
                            assertNotNull(openwrtId);
                            assertEquals("192.168.1.215", openwrtId.ipAddress);

                            PhysicalDevice cam1Dev =
                                    PhysicalDevice.find("displayName", "kamera - kurnik")
                                            .firstResult();
                            assertNotNull(cam1Dev);
                            NetworkIdentity cam1Id =
                                    NetworkIdentity.find(
                                                    "physicalDevice.id = ?1 and current = true",
                                                    cam1Dev.id)
                                            .firstResult();
                            assertNotNull(cam1Id);
                            assertEquals("192.168.1.213", cam1Id.ipAddress);
                        });
    }

    @Test
    void testNormalDhcpIpChangeStillMergesByMac() {
        String laptopMac = "00:11:22:33:44:99";
        Instant oldTime = Instant.now().minusSeconds(600);
        Instant now = Instant.now();

        NetworkSighting s1 = new NetworkSighting();
        s1.ipAddress = "192.168.10.20";
        s1.macAddress = laptopMac;
        s1.source = "MANUAL_DISCOVERY";
        s1.observedAt = oldTime;
        identityManager.saveSightingInTransaction(s1, new FingerprintVector(), "laptop");

        // Same MAC gets a new DHCP IP 10 minutes later
        NetworkSighting s2 = new NetworkSighting();
        s2.ipAddress = "192.168.10.21";
        s2.macAddress = laptopMac;
        s2.source = "DHCP_SNIFF";
        s2.observedAt = now;
        identityManager.saveSightingInTransaction(s2, new FingerprintVector(), "laptop");

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            assertEquals(1, PhysicalDevice.count());
                            List<NetworkIdentity> activeIds =
                                    NetworkIdentity.find("current = true").list();
                            assertEquals(1, activeIds.size());
                            assertEquals("192.168.10.21", activeIds.get(0).ipAddress);
                        });
    }
}
