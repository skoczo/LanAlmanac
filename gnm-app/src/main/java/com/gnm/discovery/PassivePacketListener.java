package com.gnm.discovery;

import com.gnm.model.GlobalSetting;
import com.gnm.model.NetworkSighting;
import com.gnm.model.SettingChangedEvent;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.Optional;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;
import org.pcap4j.core.*;
import org.pcap4j.packet.*;

@ApplicationScoped
public class PassivePacketListener {

    private static final Logger LOG = Logger.getLogger(PassivePacketListener.class);

    private volatile boolean running = true;
    private volatile boolean capturing = false;
    private PcapHandle handle;
    private Thread captureThread;
    private final java.util.concurrent.locks.ReentrantLock lifecycleLock =
            new java.util.concurrent.locks.ReentrantLock();

    private volatile String localMacAddress;
    private final java.util.concurrent.atomic.AtomicReference<org.pcap4j.util.MacAddress>
            localPcapMac = new java.util.concurrent.atomic.AtomicReference<>();
    private final java.util.concurrent.atomic.AtomicReference<java.net.Inet4Address> localPcapIpv4 =
            new java.util.concurrent.atomic.AtomicReference<>();
    private final java.util.Set<String> localIpAddresses =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    private static final int MAX_PENDING_ARP_PROBES = 1024;
    private static final int ARP_DRAIN_BATCH_SIZE = 32;
    private final java.util.Queue<String> pendingArpProbes =
            new java.util.concurrent.ConcurrentLinkedQueue<>();
    private final java.util.Set<String> pendingArpProbeSet =
            java.util.concurrent.ConcurrentHashMap.newKeySet();
    private final java.util.Map<String, java.util.concurrent.CompletableFuture<Boolean>>
            arpWaiters = new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.Set<String> recentArpResponders =
            java.util.concurrent.ConcurrentHashMap.newKeySet();

    private static final int MAX_CACHE_ENTRIES = 4096;
    private final java.util.Map<String, String> dhcpCache =
            new java.util.concurrent.ConcurrentHashMap<>();
    private final java.util.Map<String, String> ipToMacCache =
            new java.util.concurrent.ConcurrentHashMap<>();

    private static void putBounded(java.util.Map<String, String> cache, String key, String value) {
        if (key == null || value == null) {
            return;
        }
        if (cache.size() >= MAX_CACHE_ENTRIES) {
            cache.clear();
        }
        cache.put(key, value);
    }

    private final NetworkSightingQueue sightingQueue;
    private final com.gnm.service.SubnetFilter subnetFilter;
    private final DiscoveryModuleManager moduleManager;

    @ConfigProperty(name = "gnm.listen.interface", defaultValue = "eth0")
    String networkInterfaceProp;

    @ConfigProperty(name = "gnm.discovery.passive.enabled", defaultValue = "true")
    boolean passiveCaptureEnabled = true;

    public void startAsync() {
        if (!passiveCaptureEnabled) {
            LOG.info("Passive packet capture is disabled by configuration.");
            return;
        }
        lifecycleLock.lock();
        try {
            if (captureThread != null && captureThread.isAlive()) {
                return;
            }
            running = true;
            // Dedicated daemon platform thread so native JNA libpcap capture/injection never pins
            // Java 21 virtual-thread carrier threads (see .agents/invariants.md Rule #2).
            captureThread =
                    Thread.ofPlatform()
                            .daemon(true)
                            .name("PassivePacketListener")
                            .start(this::startCapture);
        } finally {
            lifecycleLock.unlock();
        }
    }

    public boolean isCapturing() {
        return running && capturing;
    }

    public boolean isLocalIp(String ip) {
        return ip != null && localIpAddresses.contains(ip);
    }

    public java.util.Set<String> getLocalIpAddresses() {
        return java.util.Set.copyOf(localIpAddresses);
    }

    /**
     * Enqueues a lock-free Layer-2 {@code ARP WHO-HAS} frame to be transmitted by the dedicated
     * platform capture thread on the already-open {@link PcapHandle}.
     */
    public boolean enqueueArpProbe(String ip) {
        if (ip == null
                || ip.isBlank()
                || "0.0.0.0".equals(ip)
                || "255.255.255.255".equals(ip)
                || ip.startsWith("127.")) {
            return false;
        }
        if (isLocalIp(ip)) {
            return true;
        }
        if (!isCapturing()
                || localPcapMac.get() == null
                || localPcapIpv4.get() == null
                || !subnetFilter.isIpInSubnet(ip)) {
            return false;
        }
        if (pendingArpProbeSet.size() < MAX_PENDING_ARP_PROBES && pendingArpProbeSet.add(ip)) {
            pendingArpProbes.offer(ip);
        }
        return true;
    }

    /**
     * Sends an {@code ARP WHO-HAS} probe via the shared {@link PcapHandle} and awaits a live packet
     * response from {@code ip} using non-pinning {@link java.util.concurrent.CompletableFuture}.
     */
    public boolean probeArpAndAwait(String ip, long timeoutMs) {
        if (ip == null || ip.isBlank()) {
            return false;
        }
        if (isLocalIp(ip)) {
            return true;
        }
        if (!isCapturing()
                || localPcapMac.get() == null
                || localPcapIpv4.get() == null
                || !subnetFilter.isIpInSubnet(ip)) {
            return false;
        }
        java.util.concurrent.CompletableFuture<Boolean> waiter =
                arpWaiters.computeIfAbsent(ip, k -> new java.util.concurrent.CompletableFuture<>());
        if (!enqueueArpProbe(ip)) {
            arpWaiters.remove(ip, waiter);
            return false;
        }
        try {
            return Boolean.TRUE.equals(
                    waiter.get(
                            Math.max(50L, timeoutMs), java.util.concurrent.TimeUnit.MILLISECONDS));
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return false;
        } catch (Exception e) {
            return false;
        } finally {
            arpWaiters.remove(ip, waiter);
        }
    }

    public java.util.Set<String> drainRecentArpResponders() {
        java.util.Set<String> snapshot = new java.util.HashSet<>(recentArpResponders);
        recentArpResponders.removeAll(snapshot);
        return snapshot;
    }

    public void startCapture() {
        if (!passiveCaptureEnabled) {
            LOG.info("Passive packet capture is disabled by configuration.");
            return;
        }

        String networkInterface = getListenInterface();
        LOG.info("Initializing passive packet listener on interface: " + networkInterface);

        localIpAddresses.clear();
        localMacAddress = null;
        localPcapMac.set(null);
        localPcapIpv4.set(null);
        try {
            java.net.NetworkInterface netIf = java.net.NetworkInterface.getByName(networkInterface);
            if (netIf != null) {
                byte[] mac = netIf.getHardwareAddress();
                if (mac != null) {
                    if (mac.length == 6) {
                        localPcapMac.set(org.pcap4j.util.MacAddress.getByAddress(mac));
                    }
                    StringBuilder sb = new StringBuilder();
                    for (int i = 0; i < mac.length; i++) {
                        sb.append(String.format("%02X", mac[i]));
                        if (i < mac.length - 1) {
                            sb.append(":");
                        }
                    }
                    localMacAddress = sb.toString();
                    LOG.info("Detected local MAC address for sniffer: " + localMacAddress);
                }
                java.util.Enumeration<java.net.InetAddress> addrs = netIf.getInetAddresses();
                while (addrs.hasMoreElements()) {
                    java.net.InetAddress inetAddr = addrs.nextElement();
                    if (localPcapIpv4.get() == null
                            && inetAddr instanceof java.net.Inet4Address ipv4
                            && !ipv4.isLoopbackAddress()) {
                        localPcapIpv4.set(ipv4);
                    }
                    String ip = inetAddr.getHostAddress();
                    int percent = ip.indexOf('%');
                    if (percent > 0) {
                        ip = ip.substring(0, percent);
                    }
                    localIpAddresses.add(ip);
                }
                LOG.info("Detected local IP addresses for sniffer: " + localIpAddresses);
            }
        } catch (Exception e) {
            LOG.warn("Failed to detect local IP/MAC for interface " + networkInterface, e);
        }

        try {
            PcapNetworkInterface nif = Pcaps.getDevByName(networkInterface);
            if (nif == null) {
                String errorMsg =
                        "Network interface "
                                + networkInterface
                                + " not found on host. Passive sniffer disabled.";
                LOG.warn(errorMsg);
                moduleManager.updateError(DiscoveryModuleManager.PASSIVE_SNIFFER_ID, errorMsg);
                return;
            }

            // Open interface in promiscuous mode
            handle = nif.openLive(65535, PcapNetworkInterface.PromiscuousMode.PROMISCUOUS, 10);

            // BPF filter: ARP, DHCP (ports 67/68), mDNS (port 5353), SSDP (port 1900), and TCP SYN
            // flags
            String filter =
                    "arp or (udp port 67 or udp port 68) or (udp port 5353) or (udp port 1900) or (tcp[tcpflags] & tcp-syn != 0)";
            handle.setFilter(filter, BpfProgram.BpfCompileMode.OPTIMIZE);

            LOG.info(
                    "Passive packet sniffer successfully listening on interface: "
                            + networkInterface);
            moduleManager.updateStatus(
                    DiscoveryModuleManager.PASSIVE_SNIFFER_ID,
                    com.gnm.discovery.model.DiscoveryModuleStatus.Status.RUNNING,
                    "Passive BPF sniffer (ARP, DHCP, mDNS, TCP SYN) running on "
                            + networkInterface);

            capturing = true;
            while (running) {
                drainPendingArpProbes(handle);
                Packet packet = handle.getNextPacket();
                if (packet != null) {
                    parsePacket(packet)
                            .filter(s -> subnetFilter.isIpInSubnet(s.ipAddress))
                            .ifPresent(
                                    sighting -> {
                                        notifyArpWaiter(sighting.ipAddress);
                                        sightingQueue.offer(sighting);
                                        moduleManager.updateLastDiscovered(
                                                DiscoveryModuleManager.PASSIVE_SNIFFER_ID,
                                                "Network event detected: "
                                                        + sighting.ipAddress
                                                        + " ("
                                                        + sighting.macAddress
                                                        + ")");
                                    });
                }
            }
        } catch (Throwable e) {
            String errorMsg =
                    "Missing raw socket capabilities in container (NET_RAW/NET_ADMIN) or BPF failure: "
                            + e.getMessage();
            LOG.error(errorMsg);
            moduleManager.updateError(DiscoveryModuleManager.PASSIVE_SNIFFER_ID, errorMsg);
        } finally {
            capturing = false;
            failAllPendingArpProbes();
            cleanup();
        }
    }

    private void notifyArpWaiter(String ip) {
        if (ip == null) {
            return;
        }
        recentArpResponders.add(ip);
        java.util.concurrent.CompletableFuture<Boolean> waiter = arpWaiters.remove(ip);
        if (waiter != null) {
            waiter.complete(true);
        }
    }

    private void failAllPendingArpProbes() {
        pendingArpProbes.clear();
        pendingArpProbeSet.clear();
        for (var entry : arpWaiters.entrySet()) {
            if (arpWaiters.remove(entry.getKey(), entry.getValue())) {
                entry.getValue().complete(false);
            }
        }
    }

    private void drainPendingArpProbes(PcapHandle activeHandle) {
        org.pcap4j.util.MacAddress srcMac = localPcapMac.get();
        java.net.Inet4Address srcIp = localPcapIpv4.get();
        if (activeHandle == null || !activeHandle.isOpen() || srcMac == null || srcIp == null) {
            return;
        }
        int sent = 0;
        while (sent < ARP_DRAIN_BATCH_SIZE) {
            String targetIpStr = pendingArpProbes.poll();
            if (targetIpStr == null) {
                break;
            }
            pendingArpProbeSet.remove(targetIpStr);
            try {
                java.net.InetAddress parsed = java.net.InetAddress.getByName(targetIpStr);
                if (!(parsed instanceof java.net.Inet4Address targetIp)) {
                    continue;
                }
                ArpPacket.Builder arpBuilder = new ArpPacket.Builder();
                arpBuilder
                        .hardwareType(org.pcap4j.packet.namednumber.ArpHardwareType.ETHERNET)
                        .protocolType(org.pcap4j.packet.namednumber.EtherType.IPV4)
                        .hardwareAddrLength((byte) org.pcap4j.util.MacAddress.SIZE_IN_BYTES)
                        .protocolAddrLength(
                                (byte) org.pcap4j.util.ByteArrays.INET4_ADDRESS_SIZE_IN_BYTES)
                        .operation(org.pcap4j.packet.namednumber.ArpOperation.REQUEST)
                        .srcHardwareAddr(srcMac)
                        .srcProtocolAddr(srcIp)
                        .dstHardwareAddr(org.pcap4j.util.MacAddress.ETHER_BROADCAST_ADDRESS)
                        .dstProtocolAddr(targetIp);

                EthernetPacket.Builder etherBuilder = new EthernetPacket.Builder();
                etherBuilder
                        .dstAddr(org.pcap4j.util.MacAddress.ETHER_BROADCAST_ADDRESS)
                        .srcAddr(srcMac)
                        .type(org.pcap4j.packet.namednumber.EtherType.ARP)
                        .payloadBuilder(arpBuilder)
                        .paddingAtBuild(true);

                activeHandle.sendPacket(etherBuilder.build());
                sent++;
            } catch (Exception e) {
                LOG.debugf(
                        "Failed sending queued ARP probe to %s: %s", targetIpStr, e.getMessage());
            }
        }
    }

    String getListenInterface() {
        try {
            GlobalSetting setting =
                    io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                            .call(() -> GlobalSetting.findById("gnm.listen.interface"));
            if (setting != null && setting.value != null && !setting.value.trim().isEmpty()) {
                return setting.value.trim();
            }
        } catch (Exception e) {
            LOG.warn("Failed to read interface from DB, falling back to config property", e);
        }
        return networkInterfaceProp;
    }

    public void onSettingChanged(@Observes SettingChangedEvent event) {
        if ("gnm.listen.interface".equals(event.getKey())) {
            LOG.info(
                    "Network interface setting changed to "
                            + event.getValue()
                            + ". Restarting sniffer...");
            stop();
            startAsync();
        }
    }

    public void stop() {
        LOG.info("Stopping passive packet listener...");
        lifecycleLock.lock();
        try {
            running = false;
            capturing = false;
            failAllPendingArpProbes();
            cleanup();
            Thread t = captureThread;
            if (t != null && t != Thread.currentThread() && t.isAlive()) {
                t.interrupt();
                try {
                    t.join(500);
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                }
            }
            captureThread = null;
        } finally {
            lifecycleLock.unlock();
        }
    }

    private void cleanup() {
        if (handle != null && handle.isOpen()) {
            try {
                handle.breakLoop();
            } catch (Exception e) {
                LOG.debugf("Ignored pcap breakLoop error: %s", e.getMessage());
            }
            handle.close();
        }
    }

    private Optional<NetworkSighting> emitSighting(NetworkSighting sighting) {
        if (sighting != null && sighting.macAddress != null) {
            String cachedDhcp = dhcpCache.get(sighting.macAddress);
            if (cachedDhcp != null && !cachedDhcp.equals("{}")) {
                if (sighting.rawMetadata == null
                        || sighting.rawMetadata.isEmpty()
                        || sighting.rawMetadata.equals("{}")) {
                    sighting.rawMetadata = cachedDhcp;
                } else if (sighting.rawMetadata.startsWith("{")
                        && !sighting.rawMetadata.contains("dhcpOption55")) {
                    // Merge JSON by removing trailing } and appending
                    sighting.rawMetadata =
                            sighting.rawMetadata.substring(0, sighting.rawMetadata.length() - 1)
                                    + ","
                                    + cachedDhcp.substring(1);
                }
            }
        }
        return Optional.of(sighting);
    }

    private boolean isLocal(String ip, String mac) {
        if (ip != null && localIpAddresses.contains(ip)) {
            return true;
        }
        if (mac != null && localMacAddress != null && localMacAddress.equalsIgnoreCase(mac)) {
            return true;
        }
        return false;
    }

    private Optional<NetworkSighting> parsePacket(Packet packet) {
        try {
            Instant observedAt = Instant.now();

            // 1. ARP Packet Parsing
            if (packet.contains(ArpPacket.class)) {
                ArpPacket arp = packet.get(ArpPacket.class);
                String ip = arp.getHeader().getSrcProtocolAddr().getHostAddress();
                String mac = arp.getHeader().getSrcHardwareAddr().toString().toUpperCase();

                if (mac != null && !"00:00:00:00:00:00".equals(mac)) {
                    putBounded(ipToMacCache, ip, mac);
                }

                if (isLocal(ip, mac)) {
                    return Optional.empty();
                }

                NetworkSighting sighting = new NetworkSighting();
                sighting.ipAddress = ip;
                sighting.macAddress = mac;
                sighting.source = "PASSIVE_ARP";
                sighting.observedAt = observedAt;
                sighting.rawMetadata = "{\"protocol\":\"arp\"}";
                return emitSighting(sighting);
            }

            // 2. IP Packet Parsing
            if (packet.contains(IpV4Packet.class)) {
                IpV4Packet ipV4 = packet.get(IpV4Packet.class);
                String ip = ipV4.getHeader().getSrcAddr().getHostAddress();

                // Get MAC address from Ethernet header
                String mac = "00:00:00:00:00:00";
                if (packet.contains(EthernetPacket.class)) {
                    mac =
                            packet.get(EthernetPacket.class)
                                    .getHeader()
                                    .getSrcAddr()
                                    .toString()
                                    .toUpperCase();
                }

                if ("00:00:00:00:00:00".equals(mac)) {
                    String cachedMac = ipToMacCache.get(ip);
                    if (cachedMac != null) {
                        mac = cachedMac;
                    }
                } else {
                    putBounded(ipToMacCache, ip, mac);
                }

                if (isLocal(ip, mac)) {
                    return Optional.empty();
                }

                // DHCP Parsing (Ports 67 or 68)
                if (packet.contains(UdpPacket.class)) {
                    UdpPacket udp = packet.get(UdpPacket.class);
                    int srcPort = udp.getHeader().getSrcPort().valueAsInt();
                    int dstPort = udp.getHeader().getDstPort().valueAsInt();

                    if (srcPort == 67 || srcPort == 68 || dstPort == 67 || dstPort == 68) {
                        // Parse DHCP options and client identity from the UDP payload
                        // DHCP fixed header layout:
                        //   Offset 0:   op (1=request, 2=reply)
                        //   Offset 16:  yiaddr (your IP address - assigned by server)
                        //   Offset 28:  chaddr (client hardware/MAC address, 16 bytes)
                        //   Offset 236: magic cookie (4 bytes)
                        //   Offset 240: options start
                        String opt55 = null;
                        String opt60 = null;
                        String dhcpHostname = null;
                        String requestedIp = null;
                        String clientMac = mac; // fallback to Ethernet header
                        String clientIp = "0.0.0.0";
                        int dhcpMsgType = 0;

                        try {
                            byte[] udpPayload =
                                    udp.getPayload() != null ? udp.getPayload().getRawData() : null;
                            if (udpPayload != null && udpPayload.length > 240) {
                                int op =
                                        udpPayload[0]
                                                & 0xFF; // 1 = BOOTREQUEST (client), 2 = BOOTREPLY
                                // (server)

                                // Extract client MAC from chaddr field (bytes 28-33)
                                String chaddr =
                                        String.format(
                                                "%02X:%02X:%02X:%02X:%02X:%02X",
                                                udpPayload[28] & 0xFF,
                                                udpPayload[29] & 0xFF,
                                                udpPayload[30] & 0xFF,
                                                udpPayload[31] & 0xFF,
                                                udpPayload[32] & 0xFF,
                                                udpPayload[33] & 0xFF);
                                if (!"00:00:00:00:00:00".equals(chaddr)) {
                                    clientMac = chaddr;
                                }

                                // Extract ciaddr (client IP) from bytes 12-15
                                String ciaddr =
                                        String.format(
                                                "%d.%d.%d.%d",
                                                udpPayload[12] & 0xFF,
                                                udpPayload[13] & 0xFF,
                                                udpPayload[14] & 0xFF,
                                                udpPayload[15] & 0xFF);

                                // Extract yiaddr (assigned IP) from bytes 16-19
                                String yiaddr =
                                        String.format(
                                                "%d.%d.%d.%d",
                                                udpPayload[16] & 0xFF,
                                                udpPayload[17] & 0xFF,
                                                udpPayload[18] & 0xFF,
                                                udpPayload[19] & 0xFF);

                                // Parse DHCP options (offset 240+)
                                int i = 240;
                                while (i < udpPayload.length) {
                                    int optType = udpPayload[i] & 0xFF;
                                    if (optType == 255) break; // End option
                                    if (optType == 0) {
                                        i++;
                                        continue;
                                    } // Padding
                                    if (i + 1 >= udpPayload.length) break;
                                    int optLen = udpPayload[i + 1] & 0xFF;
                                    if (i + 2 + optLen > udpPayload.length) break;

                                    byte[] optData = new byte[optLen];
                                    System.arraycopy(udpPayload, i + 2, optData, 0, optLen);

                                    if (optType == 12) { // Hostname
                                        dhcpHostname =
                                                new String(
                                                                optData,
                                                                java.nio.charset.StandardCharsets
                                                                        .US_ASCII)
                                                        .trim();
                                    } else if (optType == 50
                                            && optLen == 4) { // Requested IP Address
                                        String reqIp =
                                                String.format(
                                                        "%d.%d.%d.%d",
                                                        optData[0] & 0xFF,
                                                        optData[1] & 0xFF,
                                                        optData[2] & 0xFF,
                                                        optData[3] & 0xFF);
                                        if (!"0.0.0.0".equals(reqIp)) {
                                            requestedIp = reqIp;
                                        }
                                    } else if (optType == 53 && optLen == 1) { // DHCP Message Type
                                        dhcpMsgType = optData[0] & 0xFF;
                                    } else if (optType == 55) { // Parameter Request List
                                        StringBuilder sb = new StringBuilder();
                                        for (int j = 0; j < optData.length; j++) {
                                            if (j > 0) sb.append(",");
                                            sb.append(optData[j] & 0xFF);
                                        }
                                        opt55 = sb.toString();
                                    } else if (optType == 60) { // Vendor Class Identifier
                                        opt60 =
                                                new String(
                                                                optData,
                                                                java.nio.charset.StandardCharsets
                                                                        .US_ASCII)
                                                        .trim();
                                    }
                                    i += 2 + optLen;
                                }

                                // Ignore DHCPDECLINE (4), DHCPNAK (6), DHCPRELEASE (7)
                                if (dhcpMsgType == 4 || dhcpMsgType == 6 || dhcpMsgType == 7) {
                                    return Optional.empty();
                                }

                                // Determine client IP: yiaddr > ciaddr > (for client BOOTREQUEST
                                // only: Option 50 requestedIp > client IP header src)
                                // Never use IP header src when op == 2 (BOOTREPLY from DHCP server,
                                // e.g. 192.168.1.1)!
                                if (!"0.0.0.0".equals(yiaddr)) {
                                    clientIp = yiaddr;
                                } else if (!"0.0.0.0".equals(ciaddr)) {
                                    clientIp = ciaddr;
                                } else if (op == 1 && requestedIp != null) {
                                    clientIp = requestedIp;
                                } else if (op == 1 && srcPort == 68 && !"0.0.0.0".equals(ip)) {
                                    clientIp = ip;
                                }
                            }
                        } catch (Exception e) {
                            LOG.debugf("Failed parsing DHCP options: %s", e.getMessage());
                        }

                        // Build JSON metadata from parsed options
                        StringBuilder meta = new StringBuilder("{");
                        boolean first = true;
                        if (opt55 != null) {
                            meta.append("\"dhcpOption55\":\"").append(opt55).append("\"");
                            first = false;
                        }
                        if (opt60 != null) {
                            if (!first) meta.append(",");
                            meta.append("\"dhcpOption60\":\"").append(opt60).append("\"");
                            first = false;
                        }
                        if (dhcpHostname != null) {
                            if (!first) meta.append(",");
                            meta.append("\"host\":\"").append(dhcpHostname).append("\"");
                        }
                        meta.append("}");
                        String metaStr = meta.toString();

                        // Cache DHCP metadata by MAC if it has valid options
                        if (clientMac != null
                                && !"00:00:00:00:00:00".equals(clientMac)
                                && !"{}".equals(metaStr)) {
                            putBounded(dhcpCache, clientMac, metaStr);
                        }
                        if (clientMac != null
                                && !"00:00:00:00:00:00".equals(clientMac)
                                && clientIp != null
                                && !"0.0.0.0".equals(clientIp)) {
                            putBounded(ipToMacCache, clientIp, clientMac);
                        }

                        // Skip if we still have no valid client IP
                        if ("0.0.0.0".equals(clientIp)) {
                            // DHCP DISCOVER with no yiaddr yet - skip, we'll capture on ACK
                            return Optional.empty();
                        }

                        // Skip if this is the local GNM host
                        if (isLocal(clientIp, clientMac)) {
                            return Optional.empty();
                        }

                        NetworkSighting sighting = new NetworkSighting();
                        sighting.ipAddress = clientIp;
                        sighting.macAddress = clientMac;
                        sighting.source = "DHCP_SNIFF";
                        sighting.observedAt = observedAt;
                        sighting.rawMetadata = metaStr;
                        return emitSighting(sighting);
                    }

                    // mDNS Sniffing (Port 5353)
                    if (srcPort == 5353 || dstPort == 5353) {
                        NetworkSighting sighting = new NetworkSighting();
                        sighting.ipAddress = ip;
                        sighting.macAddress = mac;
                        sighting.source = "MDNS_SNIFF";
                        sighting.observedAt = observedAt;
                        sighting.rawMetadata = "{\"services\":[\"_airplay._tcp\",\"_smb._tcp\"]}";
                        return emitSighting(sighting);
                    }
                }

                // TCP SYN Sniffing (SYN bit set)
                if (packet.contains(TcpPacket.class)) {
                    TcpPacket tcp = packet.get(TcpPacket.class);
                    if (tcp.getHeader().getSyn() && !tcp.getHeader().getAck()) {
                        NetworkSighting sighting = new NetworkSighting();
                        sighting.ipAddress = ip;
                        sighting.macAddress = mac;
                        sighting.source = "TCP_SYN_SNIFF";
                        sighting.observedAt = observedAt;
                        sighting.rawMetadata =
                                "{\"ttl\":"
                                        + ipV4.getHeader().getTtl()
                                        + ",\"winSize\":"
                                        + tcp.getHeader().getWindowAsInt()
                                        + "}";
                        return emitSighting(sighting);
                    }
                }
            }
        } catch (Exception e) {
            // Log parsing exception
            LOG.error("Failed to parse sniffed packet", e);
        }
        return Optional.empty();
    }

    @Inject
    public PassivePacketListener(
            NetworkSightingQueue sightingQueue,
            DiscoveryModuleManager moduleManager,
            com.gnm.service.SubnetFilter subnetFilter) {
        this.sightingQueue = sightingQueue;
        this.moduleManager = moduleManager;
        this.subnetFilter = subnetFilter;
    }
}
