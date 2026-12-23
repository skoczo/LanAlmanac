package com.gnm.fingerprint.probes;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.DataOutputStream;
import java.net.DatagramPacket;
import java.net.DatagramSocket;
import java.net.InetAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;

class DirectDnsPtrClientTest {

    @Test
    void resolvesPtrRecordOverUdpAndTimesOutCleanlyWithoutJndi() throws Exception {
        try (DatagramSocket mockDns = new DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
            mockDns.setSoTimeout(3000);
            int port = mockDns.getLocalPort();

            Thread server =
                    Thread.startVirtualThread(
                            () -> {
                                try {
                                    byte[] buf = new byte[512];
                                    DatagramPacket req = new DatagramPacket(buf, buf.length);
                                    mockDns.receive(req);

                                    byte[] qData = req.getData();
                                    // Parse QNAME end starting at offset 12
                                    int pos = 12;
                                    while (pos < req.getLength() && qData[pos] != 0) {
                                        int len = qData[pos] & 0xFF;
                                        pos += 1 + len;
                                    }
                                    int questionEnd = pos + 5; // null label + QTYPE(2) + QCLASS(2)

                                    ByteArrayOutputStream out = new ByteArrayOutputStream();
                                    DataOutputStream dos = new DataOutputStream(out);
                                    // Copy transaction ID
                                    dos.write(qData[0]);
                                    dos.write(qData[1]);
                                    // Flags: QR=1, AA=1, RCODE=0 (0x8400)
                                    dos.writeShort(0x8400);
                                    // QDCOUNT=1, ANCOUNT=1, NSCOUNT=0, ARCOUNT=0
                                    dos.writeShort(1);
                                    dos.writeShort(1);
                                    dos.writeShort(0);
                                    dos.writeShort(0);
                                    // Question echo
                                    dos.write(qData, 12, questionEnd - 12);

                                    // Answer: NAME pointer 0xC00C, TYPE=PTR(12), CLASS=IN(1),
                                    // TTL=60
                                    dos.writeShort(0xC00C);
                                    dos.writeShort(12);
                                    dos.writeShort(1);
                                    dos.writeInt(60);

                                    // RDATA: "router.lan."
                                    ByteArrayOutputStream rdata = new ByteArrayOutputStream();
                                    for (String label : new String[] {"router", "lan"}) {
                                        byte[] b = label.getBytes(StandardCharsets.UTF_8);
                                        rdata.write(b.length);
                                        rdata.write(b);
                                    }
                                    rdata.write(0);
                                    byte[] rdataBytes = rdata.toByteArray();
                                    dos.writeShort(rdataBytes.length);
                                    dos.write(rdataBytes);
                                    dos.flush();

                                    byte[] respBytes = out.toByteArray();
                                    mockDns.send(
                                            new DatagramPacket(
                                                    respBytes,
                                                    respBytes.length,
                                                    req.getAddress(),
                                                    req.getPort()));
                                } catch (Exception ignored) {
                                    // ignore shutdown
                                }
                            });

            String resolved = DirectDnsPtrClient.resolvePtr("192.168.1.42", "127.0.0.1", port, 500);
            assertEquals("router.lan", resolved);
            server.join(2000);
        }

        // Unresponsive UDP socket should return null on timeout
        try (DatagramSocket silentSocket =
                new DatagramSocket(0, InetAddress.getByName("127.0.0.1"))) {
            String timedOut =
                    DirectDnsPtrClient.resolvePtr(
                            "192.168.1.99", "127.0.0.1", silentSocket.getLocalPort(), 100);
            assertNull(timedOut);
        }
    }

    @Test
    void legacyJndiProbesAndMockDataLoaderAreRemoved() {
        Path repoRoot = Path.of("..").toAbsolutePath().normalize();
        if (!Files.exists(repoRoot.resolve("gnm-app"))) {
            repoRoot = Path.of(".").toAbsolutePath().normalize();
        }
        Path javaMain = repoRoot.resolve("gnm-app/src/main/java/com/gnm");
        assertTrue(
                !Files.exists(javaMain.resolve("service/MockDataLoader.java")),
                "MockDataLoader.java must be removed");
        assertTrue(
                !Files.exists(javaMain.resolve("fingerprint/probes/JndiSubnetGatewayProbe.java")),
                "JndiSubnetGatewayProbe.java must be removed");
        assertTrue(
                !Files.exists(javaMain.resolve("fingerprint/probes/JndiResolvConfProbe.java")),
                "JndiResolvConfProbe.java must be removed");
        assertTrue(
                !Files.exists(javaMain.resolve("fingerprint/probes/JndiDefaultGatewayProbe.java")),
                "JndiDefaultGatewayProbe.java must be removed");
    }

    @Test
    void filtersOutSyntheticCloudAndIspIpEchoReverseDnsNames() {
        assertTrue(
                DirectDnsPtrClient.isSyntheticIpEchoHostname(
                        "172.20.0.50", "ip-172-20-0-50.us-west-2.compute.internal"));
        assertTrue(
                DirectDnsPtrClient.isSyntheticIpEchoHostname(
                        "192.168.1.105", "ip-192-168-1-105.ec2.internal"));
        assertTrue(
                DirectDnsPtrClient.isSyntheticIpEchoHostname(
                        "192.168.1.105", "105-1-168-192.dynamic.isp.example"));
        assertTrue(DirectDnsPtrClient.isSyntheticIpEchoHostname("192.168.1.105", "192.168.1.105"));
        assertTrue(DirectDnsPtrClient.isSyntheticIpEchoHostname("192.168.1.105", "localhost"));

        assertFalse(DirectDnsPtrClient.isSyntheticIpEchoHostname("192.168.1.42", "router.lan"));
        assertFalse(
                DirectDnsPtrClient.isSyntheticIpEchoHostname("172.20.0.50", "android-phone.lan"));
        assertFalse(
                DirectDnsPtrClient.isSyntheticIpEchoHostname("10.0.0.1", "node-110-0-0-12.lan"));
    }
}
