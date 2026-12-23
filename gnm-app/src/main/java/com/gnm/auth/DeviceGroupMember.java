package com.gnm.auth;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import java.io.Serializable;
import java.util.Objects;
import java.util.UUID;

@Entity
@Table(name = "device_group_member")
@IdClass(DeviceGroupMember.MemberKey.class)
public class DeviceGroupMember extends PanacheEntityBase {

    @Id
    @Column(name = "group_id", nullable = false)
    public UUID groupId;

    @Id
    @Column(name = "device_id", nullable = false)
    public UUID deviceId;

    public static class MemberKey implements Serializable {
        public UUID groupId;
        public UUID deviceId;

        public MemberKey() {}

        public MemberKey(UUID groupId, UUID deviceId) {
            this.groupId = groupId;
            this.deviceId = deviceId;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof MemberKey other)) return false;
            return Objects.equals(groupId, other.groupId)
                    && Objects.equals(deviceId, other.deviceId);
        }

        @Override
        public int hashCode() {
            return Objects.hash(groupId, deviceId);
        }
    }
}
