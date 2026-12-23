package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertSame;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.dto.backup.CredentialBackup;
import com.gnm.dto.backup.FingerprintVectorBackup;
import com.gnm.dto.backup.NetworkIdentityBackup;
import com.gnm.dto.backup.NetworkLinkBackup;
import com.gnm.dto.backup.PhysicalDeviceBackup;
import com.gnm.model.Credential;
import com.gnm.model.FingerprintVector;
import com.gnm.model.NetworkIdentity;
import com.gnm.model.NetworkLink;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.model.enums.DiscoveryProtocol;
import com.gnm.model.enums.ManagementState;
import java.time.Instant;
import java.util.List;
import java.util.UUID;
import org.junit.jupiter.api.Test;

class BackupEntityMapperTest {

    private final BackupEntityMapper mapper = new BackupEntityMapper();

    @Test
    void toBackupRespectsIncludeSecretsFlagAndMapsNestedEntities() {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");

        PhysicalDevice device = new PhysicalDevice();
        device.id = UUID.randomUUID();
        device.displayName = "core-router";
        device.deviceType = DeviceType.ROUTER;
        device.osFamily = "Linux";
        device.osVersion = "24.10";
        device.manufacturer = "MikroTik";
        device.model = "RB5009";
        device.locationNote = "Rack 1";
        device.confidenceScore = 0.95;
        device.manuallyVerified = true;
        device.firstSeen = now;
        device.lastSeen = now;
        device.status = DeviceStatus.ONLINE;
        device.managementState = ManagementState.MANAGED;
        device.labels.add("infra");

        NetworkIdentity id = new NetworkIdentity();
        id.id = UUID.randomUUID();
        id.ipAddress = "10.0.0.1";
        id.macAddress = "AA:BB:CC:DD:EE:01";
        id.hostname = "router.lan";
        id.dhcpLeaseId = "lease-1";
        id.firstSeen = now;
        id.lastSeen = now;
        id.current = true;
        device.identities.add(id);

        FingerprintVector fp = new FingerprintVector();
        fp.id = UUID.randomUUID();
        fp.version = 2;
        fp.dhcpOption55 = "1,3,6";
        fp.mdnsServices = List.of("_ssh._tcp", "_http._tcp");
        fp.sshHostKeys = List.of("ssh-ed25519 AAAA");
        fp.openPorts = List.of(22, 443);
        fp.macOui = "AA:BB:CC";
        fp.capturedAt = now;
        device.fingerprints.add(fp);

        Credential cred = new Credential();
        cred.id = UUID.randomUUID();
        cred.label = "admin-ssh";
        cred.credentialType = CredentialType.SSH_KEY;
        cred.username = "admin";
        cred.port = 22;
        cred.encryptedPayload = new byte[] {1, 2, 3};
        cred.noncePayload = new byte[] {4, 5, 6};
        cred.createdAt = now;
        cred.updatedAt = now;
        device.credentials.add(cred);

        PhysicalDeviceBackup withoutSecrets = mapper.toBackup(device, false);
        assertEquals("core-router", withoutSecrets.displayName);
        assertTrue(withoutSecrets.labels.contains("infra"));
        assertEquals(1, withoutSecrets.identities.size());
        assertEquals("10.0.0.1", withoutSecrets.identities.get(0).ipAddress);
        assertEquals(1, withoutSecrets.fingerprints.size());
        assertEquals("_ssh._tcp,_http._tcp", withoutSecrets.fingerprints.get(0).mdnsServices);
        assertEquals("22,443", withoutSecrets.fingerprints.get(0).openPorts);
        assertEquals(1, withoutSecrets.credentials.size());
        assertNull(withoutSecrets.credentials.get(0).encryptedPayload);
        assertNull(withoutSecrets.credentials.get(0).noncePayload);

        PhysicalDeviceBackup withSecrets = mapper.toBackup(device, true);
        assertArrayEquals(new byte[] {1, 2, 3}, withSecrets.credentials.get(0).encryptedPayload);
        assertArrayEquals(new byte[] {4, 5, 6}, withSecrets.credentials.get(0).noncePayload);
    }

    @Test
    void fromBackupDefaultsFieldsAndWiresChildParentReferences() {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");

        PhysicalDeviceBackup dto = new PhysicalDeviceBackup();
        dto.displayName = "nas-box";
        dto.deviceType = DeviceType.NAS;
        dto.confidenceScore = null;
        dto.manuallyVerified = null;
        dto.firstSeen = now;
        dto.lastSeen = now;
        dto.status = DeviceStatus.ONLINE;
        dto.managementState = ManagementState.DISCOVERED;
        dto.labels.add("storage");

        NetworkIdentityBackup idDto = new NetworkIdentityBackup();
        idDto.ipAddress = "10.0.0.20";
        idDto.macAddress = "11:22:33:44:55:66";
        idDto.current = true;
        dto.identities.add(idDto);

        FingerprintVectorBackup fpDto = new FingerprintVectorBackup();
        fpDto.version = 1;
        fpDto.mdnsServices = "_smb._tcp,_nfs._tcp";
        fpDto.openPorts = "22,445";
        fpDto.sshHostKeys = List.of("key-1");
        dto.fingerprints.add(fpDto);

        CredentialBackup credDto = new CredentialBackup();
        credDto.label = "backup-user";
        credDto.credentialType = CredentialType.PASSWORD;
        credDto.username = "backup";
        credDto.port = 22;
        credDto.encryptedPayload = null;
        credDto.noncePayload = null;
        dto.credentials.add(credDto);

        PhysicalDevice entity = mapper.fromBackup(dto);
        assertEquals("nas-box", entity.displayName);
        assertEquals(1.0, entity.confidenceScore);
        assertFalse(entity.manuallyVerified);
        assertTrue(entity.labels.contains("storage"));

        assertEquals(1, entity.identities.size());
        assertSame(entity, entity.identities.iterator().next().physicalDevice);

        assertEquals(1, entity.fingerprints.size());
        FingerprintVector mappedFp = entity.fingerprints.iterator().next();
        assertSame(entity, mappedFp.physicalDevice);
        assertEquals(List.of("_smb._tcp", "_nfs._tcp"), mappedFp.mdnsServices);
        assertEquals(List.of(22, 445), mappedFp.openPorts);

        assertEquals(1, entity.credentials.size());
        assertSame(entity, entity.credentials.get(0).physicalDevice);
        assertNotNull(entity.credentials.get(0).encryptedPayload);
        assertEquals(0, entity.credentials.get(0).encryptedPayload.length);
        assertNotNull(entity.credentials.get(0).noncePayload);
        assertEquals(0, entity.credentials.get(0).noncePayload.length);
    }

    @Test
    void networkLinkMappingHandlesNullAndPopulatedEndpoints() {
        Instant now = Instant.parse("2026-06-01T12:00:00Z");
        PhysicalDevice src = new PhysicalDevice();
        src.id = UUID.randomUUID();

        NetworkLink link = new NetworkLink();
        link.id = UUID.randomUUID();
        link.sourceDevice = src;
        link.targetDevice = null;
        link.sourceInterface = "eth0";
        link.targetInterface = "eth1";
        link.discoveryProtocol = DiscoveryProtocol.LLDP;
        link.lastVerified = now;

        NetworkLinkBackup dto = mapper.toBackup(link);
        assertEquals(src.id, dto.sourceDeviceId);
        assertNull(dto.targetDeviceId);
        assertEquals("eth0", dto.sourceInterface);
        assertEquals(DiscoveryProtocol.LLDP, dto.discoveryProtocol);

        NetworkLink restored = mapper.fromBackup(dto);
        assertEquals("eth0", restored.sourceInterface);
        assertEquals("eth1", restored.targetInterface);
        assertEquals(DiscoveryProtocol.LLDP, restored.discoveryProtocol);
        assertEquals(now, restored.lastVerified);
        assertNull(restored.sourceDevice);
        assertNull(restored.targetDevice);
    }
}
