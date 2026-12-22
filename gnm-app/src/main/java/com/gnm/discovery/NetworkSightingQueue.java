package com.gnm.discovery;

import com.gnm.metrics.GnmMetrics;
import com.gnm.model.NetworkSighting;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.util.concurrent.BlockingQueue;
import java.util.concurrent.LinkedBlockingQueue;

/**
 * Thread-safe FIFO queue that acts as the boundary between the <em>discovery producers</em>
 * (passive BPF sniffer, ICMP sweeper, DHCP listener, mDNS probe, etc.) and the <em>processing
 * consumer</em> ({@link com.gnm.fingerprint.FingerprintEngine}).
 *
 * <p>Each network packet or probe result that reveals a device on the network is wrapped in a
 * {@link com.gnm.model.NetworkSighting} and dropped here via {@link #offer}. The FingerprintEngine
 * drains the queue in its dedicated virtual-thread loop, performing fingerprinting, deduplication,
 * and device persistence — decoupled from the capture threads.
 *
 * <p>The internal queue is bounded to <strong>1 000 entries</strong> to prevent unbounded memory
 * growth during traffic bursts. Excess sightings are silently dropped by {@link #offer}
 * (non-blocking); this is acceptable because the FingerprintEngine debounces repeated sightings for
 * the same IP/MAC within a short window anyway.
 */
@ApplicationScoped
public class NetworkSightingQueue {

    private final BlockingQueue<NetworkSighting> queue;
    private final GnmMetrics metrics;
    private final com.gnm.fingerprint.DeviceLivenessManager livenessManager;
    private final com.gnm.service.SubnetFilter subnetFilter;

    public NetworkSightingQueue() {
        this.queue = new LinkedBlockingQueue<>(1000);
        this.metrics = null;
        this.livenessManager = null;
        this.subnetFilter = null;
    }

    public NetworkSightingQueue(GnmMetrics metrics) {
        this.queue = new LinkedBlockingQueue<>(1000);
        this.metrics = metrics;
        this.livenessManager = null;
        this.subnetFilter = null;
    }

    @Inject
    public NetworkSightingQueue(
            GnmMetrics metrics,
            com.gnm.fingerprint.DeviceLivenessManager livenessManager,
            com.gnm.service.SubnetFilter subnetFilter) {
        this.queue = new LinkedBlockingQueue<>(4096);
        this.metrics = metrics;
        this.livenessManager = livenessManager;
        this.subnetFilter = subnetFilter;
    }

    @jakarta.annotation.PostConstruct
    void initMetrics() {
        if (metrics != null) {
            metrics.registerQueueDepthGauge(this::size);
        }
    }

    public boolean offer(NetworkSighting sighting) {
        // Refresh in-memory liveness and Live Discovery Stream immediately at ingestion
        // so downstream DB/probe backpressure never stalls SmartPresence tracking.
        if (livenessManager != null
                && sighting != null
                && sighting.ipAddress != null
                && !sighting.ipAddress.isBlank()
                && (subnetFilter == null || subnetFilter.isIpInSubnet(sighting.ipAddress))) {
            livenessManager.recordActivity(sighting.ipAddress);
        }
        boolean accepted = queue.offer(sighting);
        if (metrics != null) {
            metrics.recordSightingOffered(accepted);
        }
        return accepted;
    }

    public NetworkSighting take() throws InterruptedException {
        return queue.take();
    }

    public int size() {
        return queue.size();
    }

    public void clear() {
        queue.clear();
    }
}
