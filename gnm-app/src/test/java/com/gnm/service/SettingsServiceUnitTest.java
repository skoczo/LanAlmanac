package com.gnm.service;

import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import com.gnm.auth.DynamicOidcTenantResolver;
import org.junit.jupiter.api.Test;

class SettingsServiceUnitTest {

    @Test
    void validatesAllSupportedSettingCategoriesAndRejectsMalformedInputs() {
        DynamicOidcTenantResolver oidc = mock(DynamicOidcTenantResolver.class);
        when(oidc.isAllowPrivateIssuer()).thenReturn(true);
        SettingsService svc = new SettingsService(null, oidc);

        assertEquals("DISCOVERY", svc.validateValue("APP_MODE", " DISCOVERY "));
        assertEquals("DETECTION", svc.validateValue("APP_MODE", "DETECTION"));
        assertThrows(
                IllegalArgumentException.class, () -> svc.validateValue("APP_MODE", "UNKNOWN"));

        assertEquals("true", svc.validateValue("ENABLE_ACTIVE_SCANNING", "TRUE"));
        assertEquals("false", svc.validateValue("notify.webhook.enabled", "False"));
        assertThrows(
                IllegalArgumentException.class, () -> svc.validateValue("oidc.enabled", "maybe"));

        assertEquals("30", svc.validateValue("retention.status_history.days", "30"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("retention.patch_job.days", "0"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("retention.patch_job.days", "4000"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("retention.patch_job.days", "abc"));

        assertEquals("14", svc.validateValue("backup.schedule.retain-count", "14"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("backup.schedule.retain-count", "0"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("backup.schedule.retain-count", "91"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("backup.schedule.retain-count", "nan"));

        assertEquals("0 0 3 * * ?", svc.validateValue("backup.schedule.cron", "0 0 3 * * ?"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("backup.schedule.cron", ""));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("backup.schedule.cron", "0 0\n* * *"));

        assertEquals("5", svc.validateValue("DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD", "5"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD", "0"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD", "1001"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD", "bad"));

        assertEquals("eth0.10", svc.validateValue("gnm.listen.interface", "eth0.10"));
        assertEquals("", svc.validateValue("gnm.listen.interface", ""));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("gnm.listen.interface", "eth0;rm -rf"));

        assertEquals(
                "192.168.1.0/24,10.0.0.1,fd00::/64",
                svc.validateValue("gnm.subnet", "192.168.1.0/24,10.0.0.1,fd00::/64"));
        assertThrows(IllegalArgumentException.class, () -> svc.validateValue("gnm.subnet", ""));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("gnm.subnet", "192.168.1.0/24,"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("gnm.subnet", "192.168.1.0/24/8"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("gnm.subnet", "192.168.1.0/xx"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("gnm.subnet", "192.168.1.0/33"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("gnm.subnet", "example.com/24"));

        assertEquals(
                "https://10.10.0.5/realms/gnm",
                svc.validateValue("oidc.authority.url", "https://10.10.0.5/realms/gnm"));
        assertEquals("gnm-web", svc.validateValue("oidc.client.id", "gnm-web"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("oidc.client.id", "bad\u0007id"));

        assertEquals(
                "realm_access/roles",
                svc.validateValue("oidc.role.claim.path", "realm_access/roles"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("oidc.role.claim.path", "roles$bad"));

        assertEquals(
                "https://hooks.example.com/gnm",
                svc.validateValue("notify.webhook.url", "https://hooks.example.com/gnm"));
        assertEquals("lan-alerts_1", svc.validateValue("notify.ntfy.topic", "lan-alerts_1"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("notify.ntfy.topic", "bad/topic"));

        assertEquals("Debian,Ubuntu", svc.validateValue("vuln.sync.ecosystems", "Debian,Ubuntu"));
        assertThrows(
                IllegalArgumentException.class,
                () -> svc.validateValue("vuln.sync.ecosystems", "bad\u0000val"));
    }

    @Test
    void validatesOidcAuthorityUrlAgainstLoopbackPrivateCgnatAndUlaTargets() {
        assertThrows(
                IllegalArgumentException.class,
                () -> DynamicOidcTenantResolver.validateAuthorityUrl("", false));
        assertThrows(
                IllegalArgumentException.class,
                () -> DynamicOidcTenantResolver.validateAuthorityUrl("http://1.1.1.1/oidc", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://user:pass@1.1.1.1/oidc", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://1.1.1.1/oidc?foo=1", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://localhost/oidc", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://sub.localhost/oidc", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://127.0.0.1/oidc", true));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://100.64.1.10/oidc", false));
        assertThrows(
                IllegalArgumentException.class,
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://[fd12:3456::1]/oidc", false));

        assertDoesNotThrow(
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://100.64.1.10/oidc", true));
        assertDoesNotThrow(
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://[fd12:3456::1]/oidc", true));
        assertDoesNotThrow(
                () ->
                        DynamicOidcTenantResolver.validateAuthorityUrl(
                                "https://8.8.8.8/realms/gnm", false));
    }
}
