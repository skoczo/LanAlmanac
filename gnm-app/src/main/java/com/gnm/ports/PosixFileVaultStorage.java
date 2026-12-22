package com.gnm.ports;

import jakarta.enterprise.context.ApplicationScoped;
import java.io.IOException;
import java.nio.file.AtomicMoveNotSupportedException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermission;
import java.util.Set;

/** File-backed {@link VaultStorage} enforcing 0700 parent directory and 0600 atomic writes. */
@ApplicationScoped
public class PosixFileVaultStorage implements VaultStorage {

    private static final Set<PosixFilePermission> DIR_PERMS =
            Set.of(
                    PosixFilePermission.OWNER_READ,
                    PosixFilePermission.OWNER_WRITE,
                    PosixFilePermission.OWNER_EXECUTE);
    private static final Set<PosixFilePermission> FILE_PERMS =
            Set.of(PosixFilePermission.OWNER_READ, PosixFilePermission.OWNER_WRITE);

    @Override
    public boolean exists(Path path) {
        return path != null && Files.exists(path);
    }

    @Override
    public byte[] readAllBytes(Path path) throws IOException {
        return Files.readAllBytes(path);
    }

    @Override
    public void writeSecure(Path target, byte[] content) throws IOException {
        Path absTarget = target.toAbsolutePath();
        Path parent = absTarget.getParent();
        if (parent != null) {
            Files.createDirectories(parent);
            applyPermissionsIfPosix(parent, DIR_PERMS);
        }

        Path tmp = Files.createTempFile(parent, ".vault_tmp_", ".bin");
        try {
            applyPermissionsIfPosix(tmp, FILE_PERMS);
            Files.write(tmp, content);
            applyPermissionsIfPosix(tmp, FILE_PERMS);
            try {
                Files.move(
                        tmp,
                        absTarget,
                        StandardCopyOption.REPLACE_EXISTING,
                        StandardCopyOption.ATOMIC_MOVE);
            } catch (AtomicMoveNotSupportedException e) {
                Files.move(tmp, absTarget, StandardCopyOption.REPLACE_EXISTING);
            }
            applyPermissionsIfPosix(absTarget, FILE_PERMS);
        } finally {
            Files.deleteIfExists(tmp);
        }
    }

    private static void applyPermissionsIfPosix(Path path, Set<PosixFilePermission> perms)
            throws IOException {
        try {
            Files.setPosixFilePermissions(path, perms);
        } catch (UnsupportedOperationException ignored) {
            // Non-POSIX filesystem fallback
        }
    }
}
