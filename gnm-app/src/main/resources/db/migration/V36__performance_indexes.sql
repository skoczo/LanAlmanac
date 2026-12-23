-- P2-1 / Stage 9.4: Performance indexes for high-frequency device, identity, threat, and service lookups
CREATE INDEX IF NOT EXISTS idx_credential_physical_device_id ON credential (physical_device_id);
CREATE INDEX IF NOT EXISTS idx_network_identity_mac_address ON network_identity (mac_address);
CREATE INDEX IF NOT EXISTS idx_threat_event_resolved_detected_at ON threat_event (resolved, detected_at DESC);
CREATE INDEX IF NOT EXISTS idx_network_service_physical_device_id ON network_service (physical_device_id);
