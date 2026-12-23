package com.gnm.auth;

import java.util.Set;

/**
 * Canonical RBAC roles and fine-grained device permissions used across REST and WebSocket
 * endpoints.
 */
public final class Permissions {

    public static final String ROLE_ADMIN = "gnm-admin";
    public static final String ROLE_OPERATOR = "gnm-operator";
    public static final String ROLE_VIEWER = "gnm-viewer";

    public static final String DEVICE_VIEW = "device.view";
    public static final String DEVICE_EDIT = "device.edit";
    public static final String DEVICE_TERMINAL = "device.terminal";
    public static final String CREDENTIAL_USE = "credential.use";
    public static final String CREDENTIAL_REVEAL = "credential.reveal";
    public static final String PACKAGE_INVENTORY = "package.inventory";
    public static final String PACKAGE_PATCH = "package.patch";
    public static final String THREAT_RESOLVE = "threat.resolve";

    public static final Set<String> ALL_DEVICE_PERMISSIONS =
            Set.of(
                    DEVICE_VIEW,
                    DEVICE_EDIT,
                    DEVICE_TERMINAL,
                    CREDENTIAL_USE,
                    CREDENTIAL_REVEAL,
                    PACKAGE_INVENTORY,
                    PACKAGE_PATCH,
                    THREAT_RESOLVE);

    private static final Set<String> OPERATOR_PERMISSIONS =
            Set.of(
                    DEVICE_VIEW,
                    DEVICE_EDIT,
                    DEVICE_TERMINAL,
                    CREDENTIAL_USE,
                    PACKAGE_INVENTORY,
                    PACKAGE_PATCH,
                    THREAT_RESOLVE);

    private static final Set<String> VIEWER_PERMISSIONS = Set.of(DEVICE_VIEW);

    private Permissions() {}

    public static boolean rolePermits(Set<String> roles, String permission) {
        if (roles == null || roles.isEmpty() || permission == null || permission.isBlank()) {
            return false;
        }
        if (roles.contains(ROLE_ADMIN)) {
            return true;
        }
        if (roles.contains(ROLE_OPERATOR) && OPERATOR_PERMISSIONS.contains(permission)) {
            return true;
        }
        return roles.contains(ROLE_VIEWER) && VIEWER_PERMISSIONS.contains(permission);
    }
}
