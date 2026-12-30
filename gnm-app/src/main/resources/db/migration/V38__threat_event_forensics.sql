-- Add forensic context & sighting tracking to threat_event and indexes for fast alert queries.
ALTER TABLE threat_event
    ADD COLUMN IF NOT EXISTS mac_vendor VARCHAR(160),
    ADD COLUMN IF NOT EXISTS mac_randomized BOOLEAN NOT NULL DEFAULT FALSE,
    ADD COLUMN IF NOT EXISTS first_seen_at TIMESTAMPTZ,
    ADD COLUMN IF NOT EXISTS sighting_count INTEGER NOT NULL DEFAULT 1,
    ADD COLUMN IF NOT EXISTS evidence TEXT;

UPDATE threat_event
SET first_seen_at = detected_at
WHERE first_seen_at IS NULL AND detected_at IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_threat_event_resolved_detected
    ON threat_event (resolved, detected_at DESC);

CREATE INDEX IF NOT EXISTS idx_threat_event_mac_resolved
    ON threat_event (mac_address, resolved);
