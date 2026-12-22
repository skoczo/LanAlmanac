package com.gnm.auth;

import com.gnm.model.GlobalSetting;
import com.gnm.model.SettingChangedEvent;
import io.quarkus.oidc.OidcTenantConfig;
import io.quarkus.oidc.TenantConfigResolver;
import io.smallrye.mutiny.Uni;
import io.vertx.ext.web.RoutingContext;
import jakarta.enterprise.context.ApplicationScoped;
import jakarta.enterprise.event.Observes;
import java.net.InetAddress;
import java.net.URI;
import java.net.UnknownHostException;
import java.util.Locale;
import java.util.Set;
import java.util.concurrent.atomic.AtomicReference;
import org.eclipse.microprofile.config.inject.ConfigProperty;
import org.jboss.logging.Logger;

@ApplicationScoped
public class DynamicOidcTenantResolver implements TenantConfigResolver {

    private static final Logger LOG = Logger.getLogger(DynamicOidcTenantResolver.class);
    private static final Set<String> LOCALHOST_NAMES =
            Set.of("localhost", "localhost.localdomain", "ip6-localhost", "ip6-loopback");

    @ConfigProperty(name = "gnm.oidc.allow-private-issuer", defaultValue = "false")
    boolean allowPrivateIssuer;

    private record CachedOidcConfig(OidcTenantConfig config) {}

    private final AtomicReference<CachedOidcConfig> cachedConfig = new AtomicReference<>();

    @Override
    public Uni<OidcTenantConfig> resolve(
            RoutingContext routingContext,
            io.quarkus.oidc.OidcRequestContext<OidcTenantConfig> requestContext) {
        CachedOidcConfig cached = cachedConfig.get();
        if (cached != null) {
            return Uni.createFrom().item(cached.config());
        }
        return Uni.createFrom()
                .item(this::loadAndCacheConfig)
                .runSubscriptionOn(
                        io.smallrye.mutiny.infrastructure.Infrastructure.getDefaultWorkerPool());
    }

    private OidcTenantConfig loadAndCacheConfig() {
        CachedOidcConfig existing = cachedConfig.get();
        if (existing != null) {
            return existing.config();
        }
        OidcTenantConfig resolved =
                io.quarkus.narayana.jta.QuarkusTransaction.requiringNew()
                        .call(this::buildConfigFromDb);
        cachedConfig.compareAndSet(null, new CachedOidcConfig(resolved));
        return cachedConfig.get().config();
    }

    private OidcTenantConfig buildConfigFromDb() {
        GlobalSetting enabled = GlobalSetting.findById("oidc.enabled");
        if (enabled == null || !"true".equalsIgnoreCase(enabled.value)) {
            return null;
        }

        GlobalSetting authUrl = GlobalSetting.findById("oidc.authority.url");
        GlobalSetting clientId = GlobalSetting.findById("oidc.client.id");
        if (authUrl == null
                || clientId == null
                || authUrl.value == null
                || clientId.value == null
                || authUrl.value.isBlank()
                || clientId.value.isBlank()) {
            return null;
        }

        try {
            validateAuthorityUrl(authUrl.value, allowPrivateIssuer);
        } catch (IllegalArgumentException e) {
            LOG.warnf("Ignoring unsafe OIDC authority URL from settings: %s", e.getMessage());
            return null;
        }

        GlobalSetting roleClaimPath = GlobalSetting.findById("oidc.role.claim.path");
        String claimPath =
                (roleClaimPath != null
                                && roleClaimPath.value != null
                                && !roleClaimPath.value.isBlank())
                        ? roleClaimPath.value.trim()
                        : "groups";

        var builder =
                OidcTenantConfig.builder()
                        .tenantId("dynamic-oidc")
                        .authServerUrl(authUrl.value.trim())
                        .clientId(clientId.value.trim())
                        .applicationType(
                                io.quarkus.oidc.runtime.OidcTenantConfig.ApplicationType.SERVICE);

        builder.roles().roleClaimPath(claimPath).end();
        builder.token().audience(clientId.value.trim()).end();

        return builder.build();
    }

    public void onSettingChanged(@Observes SettingChangedEvent event) {
        if (event != null && event.getKey() != null && event.getKey().startsWith("oidc.")) {
            invalidateCache();
        }
    }

    public void invalidateCache() {
        cachedConfig.set(null);
    }

    public boolean isAllowPrivateIssuer() {
        return allowPrivateIssuer;
    }

    /**
     * Validates an OIDC authority URL against scheme smuggling and SSRF targets (loopback,
     * link-local, multicast, and private RFC1918/ULA ranges unless opted in).
     */
    public static void validateAuthorityUrl(String rawUrl, boolean allowPrivateIssuer) {
        if (rawUrl == null || rawUrl.isBlank()) {
            throw new IllegalArgumentException("OIDC authority URL cannot be blank");
        }
        URI uri;
        try {
            uri = URI.create(rawUrl.trim());
        } catch (IllegalArgumentException e) {
            throw new IllegalArgumentException("Malformed OIDC authority URL", e);
        }

        String scheme = uri.getScheme();
        if (scheme == null || !"https".equalsIgnoreCase(scheme)) {
            throw new IllegalArgumentException("OIDC authority URL must use https://");
        }
        if (uri.getRawUserInfo() != null
                || uri.getRawQuery() != null
                || uri.getRawFragment() != null) {
            throw new IllegalArgumentException(
                    "OIDC authority URL must not contain credentials, query, or fragment");
        }

        String host = uri.getHost();
        if (host == null || host.isBlank()) {
            throw new IllegalArgumentException("OIDC authority URL must specify a valid host");
        }
        String normalizedHost = host.toLowerCase(Locale.ROOT);
        if (normalizedHost.startsWith("[") && normalizedHost.endsWith("]")) {
            normalizedHost = normalizedHost.substring(1, normalizedHost.length() - 1);
        }
        if (LOCALHOST_NAMES.contains(normalizedHost) || normalizedHost.endsWith(".localhost")) {
            throw new IllegalArgumentException("OIDC authority URL cannot target localhost");
        }

        try {
            InetAddress[] addresses = InetAddress.getAllByName(normalizedHost);
            for (InetAddress addr : addresses) {
                validateResolvedAddress(addr, allowPrivateIssuer);
            }
        } catch (UnknownHostException e) {
            if (isIpLiteral(normalizedHost)) {
                throw new IllegalArgumentException("Invalid IP address in OIDC authority URL", e);
            }
        }
    }

    private static void validateResolvedAddress(InetAddress addr, boolean allowPrivateIssuer) {
        if (addr.isAnyLocalAddress()
                || addr.isLoopbackAddress()
                || addr.isLinkLocalAddress()
                || addr.isMulticastAddress()) {
            throw new IllegalArgumentException(
                    "OIDC authority URL cannot target loopback or link-local addresses");
        }
        if (!allowPrivateIssuer && (addr.isSiteLocalAddress() || isUniqueLocalOrCgnat(addr))) {
            throw new IllegalArgumentException(
                    "OIDC authority URL cannot target private network addresses unless gnm.oidc.allow-private-issuer=true");
        }
    }

    private static boolean isUniqueLocalOrCgnat(InetAddress addr) {
        byte[] bytes = addr.getAddress();
        if (bytes.length == 4) {
            int b0 = bytes[0] & 0xFF;
            int b1 = bytes[1] & 0xFF;
            return b0 == 100 && (b1 >= 64 && b1 <= 127);
        }
        if (bytes.length == 16) {
            return (bytes[0] & 0xFE) == 0xFC;
        }
        return false;
    }

    private static boolean isIpLiteral(String host) {
        if (host.contains(":")) {
            return true;
        }
        String[] parts = host.split("\\.");
        if (parts.length != 4) {
            return false;
        }
        for (String p : parts) {
            try {
                int v = Integer.parseInt(p);
                if (v < 0 || v > 255) {
                    return false;
                }
            } catch (NumberFormatException e) {
                return false;
            }
        }
        return true;
    }
}
