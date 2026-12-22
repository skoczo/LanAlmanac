package com.gnm.auth;

import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.security.ForbiddenException;
import io.quarkus.security.identity.SecurityIdentity;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.inject.Inject;
import java.time.Clock;
import java.time.Instant;
import java.util.HashSet;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.UUID;

/**
 * Enforces orthogonal RBAC capability + device/group scope grants (§12 / P1-17). Admins implicitly
 * hold {@code ALL} scope; non-admins are deny-by-default unless covered by a non-expired grant.
 */
@ApplicationScoped
public class AccessPolicy {

    private final Clock clock;

    @Inject
    public AccessPolicy(Clock clock) {
        this.clock = clock;
    }

    public boolean isAdmin(SecurityIdentity identity) {
        return identity != null
                && identity.getRoles() != null
                && identity.getRoles().contains(Permissions.ROLE_ADMIN);
    }

    public void requireCan(SecurityIdentity identity, String permission, UUID deviceId) {
        if (!can(identity, permission, deviceId)) {
            throw new ForbiddenException("Access denied for permission " + permission);
        }
    }

    public boolean can(SecurityIdentity identity, String permission, UUID deviceId) {
        if (identity == null || identity.isAnonymous() || identity.getPrincipal() == null) {
            return false;
        }
        return can(identity.getPrincipal().getName(), identity.getRoles(), permission, deviceId);
    }

    public boolean can(String username, Set<String> roles, String permission, UUID deviceId) {
        if (username == null || username.isBlank() || deviceId == null) {
            return false;
        }
        if (!Permissions.rolePermits(roles, permission)) {
            return false;
        }
        if (roles != null && roles.contains(Permissions.ROLE_ADMIN)) {
            return true;
        }
        Optional<Set<UUID>> visible = visibleDeviceIds(username, roles, permission);
        return visible.map(ids -> ids.contains(deviceId)).orElse(true);
    }

    /**
     * Returns {@link Optional#empty()} when the caller has unrestricted {@code ALL} scope, or a set
     * of visible device IDs granted directly or through group membership.
     */
    public Optional<Set<UUID>> visibleDeviceIds(SecurityIdentity identity, String permission) {
        if (identity == null || identity.isAnonymous() || identity.getPrincipal() == null) {
            return Optional.of(Set.of());
        }
        return visibleDeviceIds(identity.getPrincipal().getName(), identity.getRoles(), permission);
    }

    public Optional<Set<UUID>> visibleDeviceIds(
            String username, Set<String> roles, String permission) {
        if (!Permissions.rolePermits(roles, permission)) {
            return Optional.of(Set.of());
        }
        if (roles != null && roles.contains(Permissions.ROLE_ADMIN)) {
            return Optional.empty();
        }
        Instant now = clock != null ? clock.instant() : Instant.now();
        return QuarkusTransaction.requiringNew()
                .call(
                        () -> {
                            List<AccessGrant> grants =
                                    AccessGrant.find(
                                                    "(subjectType = ?1 and subjectId = ?2) "
                                                            + "or (subjectType = ?3 and subjectId in ?4)",
                                                    AccessGrant.SubjectType.USER,
                                                    username,
                                                    AccessGrant.SubjectType.OIDC_GROUP,
                                                    roles != null && !roles.isEmpty()
                                                            ? roles
                                                            : Set.of("__none__"))
                                            .list();
                            Set<UUID> allowedGroupIds = new HashSet<>();
                            Set<UUID> allowedDeviceIds = new HashSet<>();
                            for (AccessGrant grant : grants) {
                                if (grant.expiresAt != null && !grant.expiresAt.isAfter(now)) {
                                    continue;
                                }
                                if (grant.permissions == null
                                        || !grant.permissions.contains(permission)) {
                                    continue;
                                }
                                if (grant.scopeType == AccessGrant.ScopeType.ALL) {
                                    return Optional.empty();
                                } else if (grant.scopeType == AccessGrant.ScopeType.DEVICE
                                        && grant.scopeId != null) {
                                    allowedDeviceIds.add(grant.scopeId);
                                } else if (grant.scopeType == AccessGrant.ScopeType.GROUP
                                        && grant.scopeId != null) {
                                    allowedGroupIds.add(grant.scopeId);
                                }
                            }
                            if (!allowedGroupIds.isEmpty()) {
                                List<DeviceGroupMember> members =
                                        DeviceGroupMember.list("groupId in ?1", allowedGroupIds);
                                for (DeviceGroupMember m : members) {
                                    allowedDeviceIds.add(m.deviceId);
                                }
                            }
                            return Optional.of(allowedDeviceIds);
                        });
    }
}
