package com.gnm.ports;

import java.io.IOException;
import java.nio.file.Path;

/** Seam for persisting and loading vault and key material with strict POSIX permissions. */
public interface VaultStorage {

    boolean exists(Path path);

    byte[] readAllBytes(Path path) throws IOException;

    void writeSecure(Path target, byte[] content) throws IOException;
}
