package com.gnm.discovery;

import com.gnm.model.NetworkSighting;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

@ApplicationScoped
public class IcmpSweeper {

    private static final Logger LOG = Logger.getLogger(IcmpSweeper.class);

    // Hard deadline for a full /24 sweep — hosts that don't answer within this window are
    // considered offline
    private static final int SWEEP_TIMEOUT_SECONDS = 60;

    // Limit concurrency to prevent fork bombs and virtual-thread carrier starvation
    private static final java.util.concurrent.Semaphore processPermits =
            new java.util.concurrent.Semaphore(16);
    private static final java.util.concurrent.Semaphore sweepHostPermits =
            new java.util.concurrent.Semaphore(16);
    // Strict single-permit cap on JNI InetAddress.isReachable0 so native C poll() can never pin all
    // virtual-thread carrier threads on low-vCPU hosts.
    private static final java.util.concurrent.Semaphore jniIcmpPermits =
            new java.util.concurrent.Semaphore(1);

    // Per-host timeouts — balance detection reliability vs sweep speed
    private static final int PING_TIMEOUT_MS = 1000;
    private static final int PORT_TIMEOUT_MS = 250;
    private static final int ARP_TIMEOUT_MS = 800; // L2 ARP covers Android Doze / firewalled hosts
    private static final int[] PROBE_PORTS = {
        22, 53, 80, 443, 445, 554, 1883, 3000, 5000, 6053, 7125, 8000, 8006, 8080, 8123, 8291, 8443,
        9000, 9100, 9443
    };

    private final NetworkSightingQueue sightingQueue;

    private final DiscoveryModuleManager moduleManager;

    private final PassivePacketListener passivePacketListener;

    @ConfigProperty(name = "gnm.subnet", defaultValue = "192.168.1.0/24")
    String subnetConfig;

    public java.util.Set<String> sweep() {
        return sweep(java.util.Collections.emptySet());
    }

    public java.util.Set<String> sweep(java.util.Set<String> skipIps) {
        moduleManager.updateStatus(
                DiscoveryModuleManager.ICMP_SWEEPER_ID,
                com.gnm.discovery.model.DiscoveryModuleStatus.Status.RUNNING,
                "Executing ICMP sweep on subnet: " + subnetConfig);
        String[] subnets = subnetConfig.split(",");
        java.util.Set<String> allLiveIps =
                java.util.Collections.synchronizedSet(new java.util.HashSet<>());

        try (ExecutorService subnetExecutor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<CompletableFuture<java.util.Set<String>>> subnetFutures = new ArrayList<>();
            for (String subnet : subnets) {
                String trimmed = subnet.trim();
                subnetFutures.add(
                        CompletableFuture.supplyAsync(
                                () -> sweepSubnet(trimmed, skipIps), subnetExecutor));
            }
            for (CompletableFuture<java.util.Set<String>> f : subnetFutures) {
                try {
                    allLiveIps.addAll(f.get((long) SWEEP_TIMEOUT_SECONDS + 5L, TimeUnit.SECONDS));
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    subnetFutures.forEach(fut -> fut.cancel(true));
                    subnetExecutor.shutdownNow();
                    LOG.debug("Subnet ICMP sweep task interrupted", e);
                } catch (Exception e) {
                    subnetFutures.forEach(fut -> fut.cancel(true));
                    subnetExecutor.shutdownNow();
                    LOG.debug("Subnet ICMP sweep task timed out or failed", e);
                }
            }
        } catch (Exception e) {
            moduleManager.updateError(
                    DiscoveryModuleManager.ICMP_SWEEPER_ID, "ICMP sweep error: " + e.getMessage());
            return allLiveIps;
        }

        moduleManager.updateStatus(
                DiscoveryModuleManager.ICMP_SWEEPER_ID,
                com.gnm.discovery.model.DiscoveryModuleStatus.Status.STOPPED,
                "Idle — waiting for scan");
        moduleManager.updateLastDiscovered(
                DiscoveryModuleManager.ICMP_SWEEPER_ID,
                "ICMP sweep completed — " + allLiveIps.size() + " hosts responded");
        return allLiveIps;
    }

    private java.util.Set<String> sweepSubnet(String subnet, java.util.Set<String> skipIps) {
        LOG.info("Starting active ICMP sweep on subnet: " + subnet);

        String[] parts = subnet.split("/");
        String baseIp = parts[0];
        int prefix = parts.length > 1 ? Integer.parseInt(parts[1]) : 24;

        if (prefix != 24) {
            LOG.warn("ICMP Sweeper currently only supports /24 subnets. Skipping scan.");
            return java.util.Collections.emptySet();
        }

        String base = baseIp.substring(0, baseIp.lastIndexOf('.') + 1);

        long startTime = System.currentTimeMillis();
        java.util.Set<String> liveIps =
                java.util.Collections.synchronizedSet(new java.util.HashSet<>());

        // Use virtual threads — one per IP. The OS scheduler parks them cheaply while waiting for
        // I/O.
        // A hard timeout of SWEEP_TIMEOUT_SECONDS ensures the sweep always completes promptly.
        try (ExecutorService executor = Executors.newVirtualThreadPerTaskExecutor()) {
            List<CompletableFuture<Void>> futures = new ArrayList<>(254);
            for (int i = 1; i <= 254; i++) {
                final String ip = base + i;
                if (skipIps == null || !skipIps.contains(ip)) {
                    futures.add(CompletableFuture.runAsync(() -> probeIp(ip, liveIps), executor));
                }
            }

            try {
                CompletableFuture.allOf(futures.toArray(CompletableFuture<?>[]::new))
                        .get(SWEEP_TIMEOUT_SECONDS, TimeUnit.SECONDS);
            } catch (java.util.concurrent.TimeoutException e) {
                LOG.warnf(
                        "ICMP sweep for %s hit %ds hard deadline — %d hosts responded so far.",
                        subnet, SWEEP_TIMEOUT_SECONDS, liveIps.size());
                // Cancel remaining probes and interrupt worker virtual threads so close() returns
                // promptly
                futures.forEach(f -> f.cancel(true));
                executor.shutdownNow();
            } catch (InterruptedException e) {
                LOG.debug("ICMP sweep executor interrupted", e);
                Thread.currentThread().interrupt();
            } catch (Exception e) {
                LOG.debug("ICMP sweep execution error", e);
            }
        }

        LOG.info(
                "Active ICMP sweep completed in "
                        + (System.currentTimeMillis() - startTime)
                        + " ms.");
        return liveIps;
    }

    private void probeIp(String ip, java.util.Set<String> liveIps) {
        boolean acquired = false;
        try {
            sweepHostPermits.acquire();
            acquired = true;
            if (Thread.currentThread().isInterrupted()) {
                return;
            }
            if (checkTargetReachable(ip)) {
                LOG.debug("Host responsive to hybrid probe: " + ip);
                liveIps.add(ip);

                NetworkSighting sighting = new NetworkSighting();
                sighting.ipAddress = ip;
                sighting.macAddress = "00:00:00:00:00:00"; // MAC will be filled by ARP scan
                sighting.source = "ICMP_SWEEP";
                sighting.observedAt = Instant.now();
                sighting.rawMetadata = "{}";

                sightingQueue.offer(sighting);
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        } catch (Exception e) {
            LOG.debugf("Host %s unreachable via ICMP sweep: %s", ip, e.getMessage());
        } finally {
            if (acquired) {
                sweepHostPermits.release();
            }
        }
    }

    private static final String PING_CMD =
            java.nio.file.Files.isExecutable(java.nio.file.Path.of("/bin/ping"))
                    ? "/bin/ping"
                    : (java.nio.file.Files.isExecutable(java.nio.file.Path.of("/usr/bin/ping"))
                            ? "/usr/bin/ping"
                            : "ping");

    @Inject com.gnm.ports.ProcessRunner processRunner;

    boolean checkInJvmIcmp(String ip) {
        try {
            return java.net.InetAddress.getByName(ip).isReachable(PING_TIMEOUT_MS);
        } catch (Exception e) {
            return false;
        }
    }

    @SuppressWarnings("java:S4036")
    public boolean checkTargetReachable(String ip) {
        return checkTargetReachable(ip, java.util.List.of());
    }

    @SuppressWarnings("java:S4036")
    public boolean checkTargetReachable(String ip, java.util.Collection<Integer> extraPorts) {
        if (ip == null
                || ip.isBlank()
                || ip.startsWith("-")
                || Thread.currentThread().isInterrupted()) {
            return false;
        }

        // 0. Local GNM host IP is inherently online while this process is running.
        if (passivePacketListener != null && passivePacketListener.isLocalIp(ip)) {
            return true;
        }

        // 1. Connected Layer-2 PCAP ARP WHO-HAS via PassivePacketListener's dedicated platform
        // thread (zero virtual-thread pinning, uses java's CAP_NET_RAW, answers in ~1-5ms even for
        // sleeping mobile devices, firewalled laptops, switches, cameras, and IoT nodes).
        if (passivePacketListener != null
                && passivePacketListener.isCapturing()
                && passivePacketListener.probeArpAndAwait(ip, ARP_TIMEOUT_MS)) {
            return true;
        }
        if (Thread.currentThread().isInterrupted()) {
            return false;
        }

        // 2. Non-pinning parallel TCP port probes (covers localhost, routed L3 subnets, and
        // environments without CAP_NET_RAW; "Connection refused" RST still proves host is alive).
        java.util.Set<Integer> portsToProbe = new java.util.LinkedHashSet<>();
        if (extraPorts != null) {
            for (Integer p : extraPorts) {
                if (p != null && p > 0 && p <= 65535) {
                    portsToProbe.add(p);
                }
            }
        }
        for (int p : PROBE_PORTS) {
            portsToProbe.add(p);
        }

        java.util.concurrent.atomic.AtomicBoolean tcpReachable =
                new java.util.concurrent.atomic.AtomicBoolean(false);
        try (ExecutorService portExec = Executors.newVirtualThreadPerTaskExecutor()) {
            List<CompletableFuture<Void>> portFutures = new ArrayList<>(portsToProbe.size());
            for (int port : portsToProbe) {
                portFutures.add(
                        CompletableFuture.runAsync(
                                () -> {
                                    if (tcpReachable.get()) {
                                        return;
                                    }
                                    try (java.net.Socket socket = new java.net.Socket()) {
                                        socket.connect(
                                                new java.net.InetSocketAddress(ip, port),
                                                PORT_TIMEOUT_MS);
                                        tcpReachable.set(true);
                                    } catch (java.io.IOException e) {
                                        if (e.getMessage() != null
                                                && e.getMessage()
                                                        .toLowerCase()
                                                        .contains("refused")) {
                                            tcpReachable.set(true);
                                        }
                                    }
                                },
                                portExec));
            }
            try {
                CompletableFuture.allOf(portFutures.toArray(CompletableFuture<?>[]::new))
                        .get(PORT_TIMEOUT_MS + 250L, TimeUnit.MILLISECONDS);
            } finally {
                if (tcpReachable.get()) {
                    portFutures.forEach(f -> f.cancel(true));
                    portExec.shutdownNow();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception ignored) {
            // Fall through to ping/ICMP probe
        }
        if (tcpReachable.get()) {
            return true;
        }
        if (Thread.currentThread().isInterrupted()) {
            return false;
        }

        com.gnm.ports.ProcessRunner runner =
                processRunner != null ? processRunner : new com.gnm.ports.DefaultProcessRunner();

        // 3. System ping via ProcessRunner (Process.waitFor unmounts virtual threads cleanly).
        try {
            if (processPermits.tryAcquire(500, TimeUnit.MILLISECONDS)) {
                try {
                    com.gnm.ports.ProcessRunner.ProcessResult res =
                            runner.run(
                                    new com.gnm.ports.ProcessRunner.ProcessRequest(
                                            List.of(PING_CMD, "-n", "-c", "1", "-W", "1", ip),
                                            java.util.Map.of(),
                                            java.time.Duration.ofMillis(PING_TIMEOUT_MS),
                                            null,
                                            true));
                    if (!res.timedOut() && res.exitCode() == 0) {
                        return true;
                    }
                } finally {
                    processPermits.release();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception ignored) {
            // Fall through to strictly bounded in-JVM ICMP fallback
        }

        // 4. Strictly bounded (max 1 permit) in-JVM ICMP fallback for routed L3 hosts when
        // unprivileged system ping is restricted by ping_group_range.
        try {
            if (jniIcmpPermits.tryAcquire(500, TimeUnit.MILLISECONDS)) {
                try {
                    if (java.net.InetAddress.getByName(ip).isReachable(750)) {
                        return true;
                    }
                } finally {
                    jniIcmpPermits.release();
                }
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception ignored) {
            // Unreachable
        }

        return false;
    }

    public IcmpSweeper(NetworkSightingQueue sightingQueue, DiscoveryModuleManager moduleManager) {
        this(sightingQueue, moduleManager, null);
    }

    @Inject
    public IcmpSweeper(
            NetworkSightingQueue sightingQueue,
            DiscoveryModuleManager moduleManager,
            PassivePacketListener passivePacketListener) {
        this.sightingQueue = sightingQueue;
        this.moduleManager = moduleManager;
        this.passivePacketListener = passivePacketListener;
    }
}
