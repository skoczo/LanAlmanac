package com.gnm.analytics;

import io.quarkus.hibernate.orm.panache.PanacheEntityBase;
import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.Id;
import jakarta.persistence.IdClass;
import jakarta.persistence.Table;
import java.io.Serializable;
import java.time.LocalDate;
import java.util.Objects;
import java.util.UUID;

/** Daily availability roll-up preserved when raw {@code device_status_history} rows age out. */
@Entity
@Table(name = "device_uptime_daily")
@IdClass(DeviceUptimeDaily.UptimeKey.class)
public class DeviceUptimeDaily extends PanacheEntityBase {

    @Id
    @Column(name = "device_id", nullable = false)
    public UUID physicalDeviceId;

    @Id
    @Column(name = "day", nullable = false)
    public LocalDate day;

    @Column(name = "online_seconds", nullable = false)
    public int onlineSeconds;

    @Column(name = "offline_seconds", nullable = false)
    public int offlineSeconds;

    @Column(name = "transitions", nullable = false)
    public int transitions;

    public static class UptimeKey implements Serializable {
        public UUID physicalDeviceId;
        public LocalDate day;

        public UptimeKey() {}

        public UptimeKey(UUID physicalDeviceId, LocalDate day) {
            this.physicalDeviceId = physicalDeviceId;
            this.day = day;
        }

        @Override
        public boolean equals(Object o) {
            if (this == o) return true;
            if (!(o instanceof UptimeKey other)) return false;
            return Objects.equals(physicalDeviceId, other.physicalDeviceId)
                    && Objects.equals(day, other.day);
        }

        @Override
        public int hashCode() {
            return Objects.hash(physicalDeviceId, day);
        }
    }
}
