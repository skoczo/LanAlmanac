package com.gnm.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.model.GlobalSetting;
import com.gnm.model.SettingChangedEvent;
import io.quarkus.hibernate.orm.panache.Panache;
import io.quarkus.oidc.OidcTenantConfig;
import io.quarkus.test.junit.QuarkusTest;
import jakarta.enterprise.event.Event;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import org.hibernate.SessionFactory;
import org.hibernate.stat.Statistics;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class DynamicOidcTenantResolverTest {

    @Inject DynamicOidcTenantResolver resolver;
    @Inject Event<SettingChangedEvent> settingChangedEvent;

    @BeforeEach
    @AfterEach
    @Transactional
    void setup() {
        GlobalSetting.deleteAll();
        resolver.invalidateCache();
    }

    @Test
    void validatesIssuerUrlsAgainstSsrfAndNonHttps() {
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "http://auth.example.com", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://127.0.0.1:8443/realms/gnm", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://localhost/realms/gnm", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://169.254.169.254/latest", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://10.0.0.5/realms/gnm", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://192.168.1.50/realms/gnm", false));
        assertThrows(
                IllegalArgumentException.class,
                () -> DynamicOidcTenantResolver.validateAuthorityUrl("not-a-url", false));

        // Private IP allowed only when explicitly opted-in, loopback/link-local still blocked
        DynamicOidcTenantResolver.validateAuthorityUrl("https://192.168.1.50/realms/gnm", true);
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://127.0.0.1/realms/gnm", true));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://169.254.169.254/", true));

        // Public HTTPS issuer succeeds
        DynamicOidcTenantResolver.validateAuthorityUrl(
                "https://auth.example.com/realms/gnm", false);
    }

    @Test
    void resolvesNullForTamperedOrInvalidDbIssuer() {
        setSetting("oidc.enabled", "true");
        setSetting("oidc.authority.url", "http://127.0.0.1:9000/evil");
        setSetting("oidc.client.id", "gnm-web");

        OidcTenantConfig cfg = resolver.resolve(null, null).await().indefinitely();
        assertNull(cfg, "Unsafe OIDC authority URL from DB must be rejected");
    }

    @Test
    void cachesConfigAcrossRequestsAndInvalidatesOnSettingChangedEvent() {
        setSetting("oidc.enabled", "true");
        setSetting("oidc.authority.url", "https://auth.example.com/realms/gnm");
        setSetting("oidc.client.id", "gnm-client");
        setSetting("oidc.role.claim.path", "groups");

        OidcTenantConfig first = resolver.resolve(null, null).await().indefinitely();
        assertNotNull(first);
        assertEquals("https://auth.example.com/realms/gnm", first.authServerUrl().orElse(""));
        assertTrue(first.token().audience().isPresent());

        SessionFactory sf =
                Panache.getEntityManager().getEntityManagerFactory().unwrap(SessionFactory.class);
        Statistics stats = sf.getStatistics();
        stats.setStatisticsEnabled(true);
        stats.clear();

        // Repeated calls should use cached config without DB queries
        for (int i = 0; i < 10; i++) {
            OidcTenantConfig cached = resolver.resolve(null, null).await().indefinitely();
            assertNotNull(cached);
        }
        assertEquals(0L, stats.getPrepareStatementCount(), "Cached OIDC resolve must not query DB");

        // Update DB setting and fire SettingChangedEvent -> cache invalidates and picks up new
        // value
        setSetting("oidc.enabled", "false");
        settingChangedEvent.fire(new SettingChangedEvent("oidc.enabled", "false"));

        OidcTenantConfig afterInvalidation = resolver.resolve(null, null).await().indefinitely();
        assertNull(afterInvalidation);
    }

    @Transactional
    void setSetting(String key, String value) {
        GlobalSetting setting = GlobalSetting.findById(key);
        if (setting == null) {
            setting = new GlobalSetting();
            setting.key = key;
        }
        setting.value = value;
        setting.persist();
    }
}
