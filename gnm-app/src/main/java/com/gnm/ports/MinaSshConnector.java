package com.gnm.ports;

import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.time.Duration;
import org.apache.sshd.client.SshClient;
import org.apache.sshd.client.keyverifier.ServerKeyVerifier;
import org.apache.sshd.client.session.ClientSession;

/** Production {@link SshConnector} backed by Apache MINA SSHD. */
@ApplicationScoped
public class MinaSshConnector implements SshConnector {

    @Override
    public SshClient createClient(ServerKeyVerifier verifier) {
        SshClient client = SshClient.setUpDefaultClient();
        client.setServerKeyVerifier(verifier);
        return client;
    }

    @Override
    public ClientSession connect(
            SshClient client, String username, String host, int port, Duration timeout)
            throws IOException {
        return client.connect(username, host, port).verify(timeout).getSession();
    }
}
