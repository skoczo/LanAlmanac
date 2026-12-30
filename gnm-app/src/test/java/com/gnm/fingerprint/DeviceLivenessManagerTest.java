package com.gnm.fingerprint;

import static org.junit.jupiter.api.Assertions.*;

import com.gnm.model.DeviceStatusHistory;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.time.Instant;
import java.util.concurrent.atomic.AtomicInteger;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class DeviceLivenessManagerTest {

    @Inject DeviceLivenessManager livenessManager;

    private PhysicalDevice testDevice;
    private String testIp = "10.0.0.99";

    @BeforeEach
    void setup() {
        // Clear cache between tests to avoid interference
        livenessManager.clearCache();
        livenessManager.setReachabilityCheckForTest(null);

        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            com.gnm.model.GlobalSetting activeScan =
                                    com.gnm.model.GlobalSetting.findById("ENABLE_ACTIVE_SCANNING");
                            if (activeScan == null) {
                                activeScan = new com.gnm.model.GlobalSetting();
                                activeScan.key = "ENABLE_ACTIVE_SCANNING";
                                activeScan.value = "true";
                                activeScan.persist();
                            } else {
                                activeScan.value = "true";
                                activeScan.persist();
                            }

                            com.gnm.model.GlobalSetting setting =
                                    com.gnm.model.GlobalSetting.findById(
                                            "DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD");
                            if (setting == null) {
                                setting = new com.gnm.model.GlobalSetting();
                                setting.key = "DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD";
                                setting.persist();
                            }
                            setting.value = "2";
                            setting.persist();

                            testDevice = new PhysicalDevice();
                            testDevice.displayName = "Test Device";
                            testDevice.status = DeviceStatus.ONLINE;
                            testDevice.firstSeen = Instant.now();
                            testDevice.lastSeen = Instant.now();
                            testDevice.persist();

                            NetworkIdentity id = new NetworkIdentity();
                            id.physicalDevice = testDevice;
                            id.ipAddress = testIp;
                            id.macAddress = "00:11:22:33:44:55";
                            id.firstSeen = Instant.now();
                            id.lastSeen = Instant.now();
                            id.current = true;
                            id.persist();

                            testDevice.identities.add(id);
                            testDevice.persist();
                        });
    }

    @AfterEach
    void teardown() {
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(2));
        livenessManager.setReachabilityCheckForTest(null);
        livenessManager.clearCache();
        io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .run(
                        () -> {
                            DeviceStatusHistory.deleteAll();
                            NetworkIdentity.deleteAll();
                            PhysicalDevice.deleteAll();
                        });
    }

    @Test
    void testRecordActivity() {
        livenessManager.recordActivity(testIp);
        Instant lastSeen = livenessManager.getLastSeen(testIp);
        assertNotNull(lastSeen);
        assertTrue(Instant.now().plusSeconds(1).isAfter(lastSeen));
    }

    @Test
    void testRecordActivityThrottlesPassiveHeartbeatBroadcastPerIp() {
        Instant t0 = Instant.parse("2026-06-01T12:00:00Z");
        assertTrue(livenessManager.shouldBroadcastHeartbeat(testIp, t0));
        assertFalse(livenessManager.shouldBroadcastHeartbeat(testIp, t0.plusSeconds(10)));
        assertTrue(livenessManager.shouldBroadcastHeartbeat(testIp, t0.plusSeconds(61)));
        assertTrue(livenessManager.shouldBroadcastHeartbeat("10.0.0.100", t0.plusSeconds(10)));
    }

    @Test
    void testEvaluatePresence_ActiveDevice() {
        // Device is active in memory
        livenessManager.recordActivity(testIp);

        AtomicInteger checkCalls = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    checkCalls.incrementAndGet();
                    return false;
                });

        livenessManager.evaluatePresence();

        PhysicalDevice dbDevice = PhysicalDevice.findById(testDevice.id);
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
        assertEquals(0, checkCalls.get());
    }

    @Test
    void testEvaluatePresence_WarningDevice_RespondsToPing() {
        // Push device lastSeen backward into warning zone (effActiveCheck=60, effOffline=120)
        pushDeviceLastSeenBack(90);

        AtomicInteger checkCalls = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    if (testIp.equals(ip)) {
                        checkCalls.incrementAndGet();
                    }
                    return true;
                });

        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));

        PhysicalDevice dbDevice = PhysicalDevice.findById(testDevice.id);
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
        assertNotNull(livenessManager.getLastSeen(testIp)); // Memory cache should be updated
        assertEquals(1, checkCalls.get());
    }

    @Test
    void testEvaluatePresence_WarningDevice_FailsPing() {
        // Push device lastSeen backward beyond passive silence window (90s > 60s)
        pushDeviceLastSeenBack(90);

        AtomicInteger checkCalls = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    if (testIp.equals(ip)) {
                        checkCalls.incrementAndGet();
                    }
                    return false;
                });

        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));

        assertEquals(1, checkCalls.get());

        // Should remain ONLINE after 1st failed probe because threshold is 2
        PhysicalDevice dbDevice = PhysicalDevice.findById(testDevice.id);
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
        assertEquals(1, dbDevice.consecutiveMissedProbes);
        assertNull(livenessManager.getLastSeen(testIp)); // Cache not updated
    }

    @Test
    void testEvaluatePresence_ProlongedSilence_StaysOnlineWhenReachable() {
        // Regression test: quiet hosts (even after 1 hour without passive broadcasts, e.g. on
        // startup or switched LAN) must NEVER be marked OFFLINE without failing active probes.
        pushDeviceLastSeenBack(3600);

        AtomicInteger checkCalls = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    if (testIp.equals(ip)) {
                        checkCalls.incrementAndGet();
                        return true;
                    }
                    return false;
                });

        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));

        assertEquals(1, checkCalls.get());
        PhysicalDevice dbDevice = PhysicalDevice.findById(testDevice.id);
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
        assertEquals(0, dbDevice.consecutiveMissedProbes);
        assertNotNull(livenessManager.getLastSeen(testIp));
    }

    @Test
    void testEvaluatePresence_ConsecutiveFailedProbesMarksOfflineAtThreshold() {
        pushDeviceLastSeenBack(150);

        AtomicInteger checkCalls = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    if (testIp.equals(ip)) {
                        checkCalls.incrementAndGet();
                    }
                    return false;
                });

        // 1st failed active probe cycle (1/2) -> still ONLINE
        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));
        PhysicalDevice afterFirstMiss = reloadTestDevice();
        assertEquals(DeviceStatus.ONLINE, afterFirstMiss.status);
        assertEquals(1, afterFirstMiss.consecutiveMissedProbes);

        // 2nd consecutive failed active probe cycle (2/2 == threshold) -> OFFLINE
        livenessManager.resetActiveCheckThrottleForTest();
        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));

        assertEquals(2, checkCalls.get());
        PhysicalDevice afterSecondMiss = reloadTestDevice();
        assertEquals(DeviceStatus.OFFLINE, afterSecondMiss.status);
        assertEquals(2, afterSecondMiss.consecutiveMissedProbes);
    }

    @Test
    void testEvaluatePresence_OfflineDevice_RecoversWhenReachable() {
        markDeviceOfflineAndPushLastSeenBack(150);

        AtomicInteger checkCalls = new AtomicInteger(0);
        livenessManager.setReachabilityCheckForTest(
                ip -> {
                    if (testIp.equals(ip)) {
                        checkCalls.incrementAndGet();
                        return true;
                    }
                    return false;
                });

        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));

        assertEquals(1, checkCalls.get());
        PhysicalDevice dbDevice = PhysicalDevice.findById(testDevice.id);
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
    }

    @Test
    void testEvaluatePresence_MultiIpDevice_RecoversWhenSecondIpReachable() {
        String secondaryIp = "10.0.0.100";
        addCurrentIdentity(secondaryIp);
        markDeviceOfflineAndPushLastSeenBack(150);

        livenessManager.setReachabilityCheckForTest(secondaryIp::equals);

        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));

        PhysicalDevice dbDevice = PhysicalDevice.findById(testDevice.id);
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
    }

    @Test
    void testEvaluatePresence_HistoricalIdentityDoesNotKeepDeviceOnline() {
        String historicalIp = "10.0.0.1";
        addHistoricalIdentity(historicalIp);
        pushDeviceLastSeenBack(150);
        livenessManager.setReachabilityCheckForTest(ip -> false);

        // Another active device is talking on the historical IP
        livenessManager.recordActivity(historicalIp);

        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));
        livenessManager.resetActiveCheckThrottleForTest();
        livenessManager.evaluatePresence();
        livenessManager.awaitActiveChecks(java.time.Duration.ofSeconds(5));

        PhysicalDevice dbDevice = PhysicalDevice.findById(testDevice.id);
        assertEquals(DeviceStatus.OFFLINE, dbDevice.status);
    }

    @Test
    void testEvaluatePresence_NoCurrentIdentities_RecentlySeenStaysOnline() {
        // Transient IP contention (e.g. enforceIpUniqueness clearing current=true on a shared or
        // dual-interface IP) must not immediately mark a recently-seen device OFFLINE.
        deactivateAllIdentities();

        livenessManager.evaluatePresence();

        PhysicalDevice dbDevice = reloadTestDevice();
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
    }

    @Test
    void testEvaluatePresence_NoCurrentIdentitiesMarksDeviceOfflineAfterSilence() {
        deactivateAllIdentities();
        pushDeviceLastSeenBack(90);
        // Traffic on the reassigned historical IP from another host must not keep this device
        // online once its own lastSeen is past the silence window.
        livenessManager.recordActivity(testIp);

        livenessManager.evaluatePresence();

        PhysicalDevice dbDevice = reloadTestDevice();
        assertEquals(DeviceStatus.OFFLINE, dbDevice.status);
    }

    @Test
    void testMarkOfflineIfNoActiveIdentities_AbortsWhenRecentlySeenWithinGraceWindow() {
        deactivateAllIdentities();

        livenessManager.markOfflineIfNoActiveIdentities(testDevice.id, Instant.now(), 60);

        PhysicalDevice dbDevice = reloadTestDevice();
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
    }

    @Test
    void testMarkOfflineIfNoActiveIdentities_AbortsWhenActiveIdentityExists() {
        // Simulates evaluatePresence() holding a stale snapshot where identities were empty while
        // a concurrent sighting has already re-activated a current identity.
        livenessManager.markOfflineIfNoActiveIdentities(testDevice.id, Instant.now());

        PhysicalDevice dbDevice = reloadTestDevice();
        assertEquals(DeviceStatus.ONLINE, dbDevice.status);
    }

    @Transactional
    protected void addHistoricalIdentity(String ip) {
        testDevice = PhysicalDevice.findById(testDevice.id);
        NetworkIdentity oldId = new NetworkIdentity();
        oldId.physicalDevice = testDevice;
        oldId.ipAddress = ip;
        oldId.macAddress = "00:11:22:33:44:55";
        oldId.firstSeen = Instant.now().minusSeconds(3600);
        oldId.lastSeen = Instant.now().minusSeconds(3600);
        oldId.current = false;
        oldId.persist();
        testDevice.identities.add(oldId);
        testDevice.persist();
    }

    @Transactional
    protected void deactivateAllIdentities() {
        for (NetworkIdentity id :
                NetworkIdentity.<NetworkIdentity>list("physicalDevice.id", testDevice.id)) {
            id.current = false;
            id.persist();
        }
    }

    @Transactional
    protected void addCurrentIdentity(String ip) {
        testDevice = PhysicalDevice.findById(testDevice.id);
        NetworkIdentity extraId = new NetworkIdentity();
        extraId.physicalDevice = testDevice;
        extraId.ipAddress = ip;
        extraId.macAddress = "00:11:22:33:44:66";
        extraId.firstSeen = Instant.now();
        extraId.lastSeen = Instant.now();
        extraId.current = true;
        extraId.persist();
        testDevice.identities.add(extraId);
        testDevice.persist();
    }

    @Transactional
    protected void markDeviceOfflineAndPushLastSeenBack(int seconds) {
        testDevice = PhysicalDevice.findById(testDevice.id);
        testDevice.status = DeviceStatus.OFFLINE;
        testDevice.lastSeen = Instant.now().minusSeconds(seconds);
        testDevice.persist();
    }

    private PhysicalDevice reloadTestDevice() {
        return io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                .call(() -> PhysicalDevice.findById(testDevice.id));
    }

    @Transactional
    protected void pushDeviceLastSeenBack(int seconds) {
        testDevice = PhysicalDevice.findById(testDevice.id);
        testDevice.lastSeen = Instant.now().minusSeconds(seconds);
        testDevice.persist();
    }
}
