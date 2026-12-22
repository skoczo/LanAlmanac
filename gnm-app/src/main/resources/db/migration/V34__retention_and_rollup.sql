CREATE TABLE device_uptime_daily (
    device_id UUID NOT NULL REFERENCES physical_device(id) ON DELETE CASCADE,
    day DATE NOT NULL,
    online_seconds INT NOT NULL DEFAULT 0,
    offline_seconds INT NOT NULL DEFAULT 0,
    transitions INT NOT NULL DEFAULT 0,
    PRIMARY KEY (device_id, day)
);

CREATE INDEX idx_uptime_daily_day ON device_uptime_daily (day DESC);

INSERT INTO global_setting (key, value) VALUES
    ('retention.status_history.days', '90'),
    ('retention.correlation_event.days', '90'),
    ('retention.patch_job.days', '180'),
    ('retention.package_scan.days', '180'),
    ('retention.resolved_threat.days', '180'),
    ('retention.uptime_rollup.enabled', 'true'),
    ('backup.schedule.enabled', 'false'),
    ('backup.schedule.cron', '0 0 3 * * ?'),
    ('backup.schedule.retain-count', '7')
ON CONFLICT (key) DO NOTHING;

