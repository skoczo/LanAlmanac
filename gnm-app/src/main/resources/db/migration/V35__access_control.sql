CREATE TABLE device_group (
    id UUID PRIMARY KEY,
    name VARCHAR(128) NOT NULL UNIQUE,
    description VARCHAR(512),
    created_at TIMESTAMPTZ NOT NULL
);

CREATE TABLE device_group_member (
    group_id UUID NOT NULL REFERENCES device_group(id) ON DELETE CASCADE,
    device_id UUID NOT NULL REFERENCES physical_device(id) ON DELETE CASCADE,
    PRIMARY KEY (group_id, device_id)
);

CREATE INDEX idx_device_group_member_device ON device_group_member (device_id);

CREATE TABLE access_grant (
    id UUID PRIMARY KEY,
    subject_type VARCHAR(16) NOT NULL,
    subject_id VARCHAR(128) NOT NULL,
    scope_type VARCHAR(16) NOT NULL,
    scope_id UUID,
    permissions TEXT NOT NULL,
    created_by VARCHAR(128),
    created_at TIMESTAMPTZ NOT NULL,
    expires_at TIMESTAMPTZ
);

CREATE INDEX idx_access_grant_subject ON access_grant (subject_type, subject_id);
CREATE INDEX idx_access_grant_scope ON access_grant (scope_type, scope_id);

