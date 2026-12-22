package com.gnm.ports;

import java.io.IOException;
import java.time.Duration;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.keyverifier.ServerKeyVerifier;
import org.apache.sshd.client.session.ClientSession;

/** Seam for establishing authenticated Apache MINA SSH client sessions. */
public interface SshConnector {

    SshClient createClient(ServerKeyVerifier verifier);

    ClientSession connect(
            SshClient client, String username, String host, int port, Duration timeout)
            throws IOException;
}
