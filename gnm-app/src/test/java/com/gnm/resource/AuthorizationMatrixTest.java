package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.is;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.gnm.audit.AuditResource;
import com.gnm.auth.AccessControlResource;
import com.gnm.auth.AccessGrant;
import com.gnm.auth.Permissions;
import com.gnm.model.Credential;
import com.gnm.model.GlobalSetting;
import com.gnm.model.GnmUser;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.VaultEngine;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.annotation.security.PermitAll;
import jakarta.annotation.security.RolesAllowed;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.Path;
import java.lang.reflect.Method;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class AuthorizationMatrixTest {

    private static final List<Class<?>> RESOURCE_CLASSES =
            List.of(
                    AccessControlResource.class,
                    AuditResource.class,
                    AuthTicketResource.class,
                    BackupResource.class,
                    CredentialResource.class,
                    DevicePackageResource.class,
                    DeviceResource.class,
                    DiagnosticsResource.class,
                    DiscoveryResource.class,
                    LocalAuthResource.class,
                    OsProfileResource.class,
                    PatchJobResource.class,
                    ScannerResource.class,
                    SettingsResource.class,
                    ThreatResource.class,
                    TopologyResource.class,
                    UpdateResource.class,
                    UserResource.class,
                    VaultResource.class,
                    VersionResource.class,
                    VulnerabilityResource.class);

    @Inject VaultEngine vaultEngine;

    private UUID deviceId;
    private UUID credentialId;

    @BeforeEach
    @Transactional
    void setup() {
        AccessGrant.deleteAll();
        Credential.deleteAll();
        PhysicalDevice.deleteAll();
        GlobalSetting.deleteAll();
        GnmUser.delete("username like 'matrix_%'");

        AccessGrant viewerGrant = new AccessGrant();
        viewerGrant.subjectType = AccessGrant.SubjectType.USER;
        viewerGrant.subjectId = "viewer";
        viewerGrant.scopeType = AccessGrant.ScopeType.ALL;
        viewerGrant.permissions = java.util.Set.of(Permissions.DEVICE_VIEW);
        viewerGrant.createdBy = "test";
        viewerGrant.createdAt = Instant.now();
        viewerGrant.persist();

        AccessGrant opGrant = new AccessGrant();
        opGrant.subjectType = AccessGrant.SubjectType.USER;
        opGrant.subjectId = "operator";
        opGrant.scopeType = AccessGrant.ScopeType.ALL;
        opGrant.permissions = Permissions.ALL_DEVICE_PERMISSIONS;
        opGrant.createdBy = "test";
        opGrant.createdAt = Instant.now();
        opGrant.persist();

        if (!vaultEngine.isInitialized()) {
            vaultEngine.initializeVault("test_passcode");
        } else if (!vaultEngine.isUnsealed() && !vaultEngine.unsealVault("test_passcode")) {
            new java.io.File("keys/.vault_master").delete();
            vaultEngine.initializeVault("test_passcode");
        }

        PhysicalDevice device = new PhysicalDevice();
        device.displayName = "Matrix Device";
        device.deviceType = DeviceType.SERVER;
        device.firstSeen = Instant.now();
        device.lastSeen = Instant.now();
        device.status = DeviceStatus.ONLINE;
        device.persist();
        deviceId = device.id;

        VaultEngine.EncryptedRecord enc =
                vaultEngine.encrypt("s3cr3t".getBytes(StandardCharsets.UTF_8));
        Credential cred = new Credential();
        cred.physicalDevice = device;
        cred.label = "SSH Cred";
        cred.credentialType = CredentialType.PASSWORD;
        cred.username = "ops";
        cred.encryptedPayload = enc.ciphertext;
        cred.noncePayload = enc.iv;
        cred.createdAt = Instant.now();
        cred.updatedAt = Instant.now();
        cred.persist();
        credentialId = cred.id;
    }

    @Test
    void everyResourceClassAndEndpointHasExplicitSecurityAnnotation() {
        for (Class<?> cls : RESOURCE_CLASSES) {
            boolean classAnnotated =
                    cls.isAnnotationPresent(RolesAllowed.class)
                            || cls.isAnnotationPresent(PermitAll.class)
                            || cls.isAnnotationPresent(io.quarkus.security.Authenticated.class);
            for (Method m : cls.getDeclaredMethods()) {
                boolean isEndpoint =
                        m.isAnnotationPresent(GET.class)
                                || m.isAnnotationPresent(POST.class)
                                || m.isAnnotationPresent(PUT.class)
                                || m.isAnnotationPresent(DELETE.class)
                                || m.isAnnotationPresent(Path.class);
                if (!isEndpoint) {
                    continue;
                }
                boolean methodAnnotated =
                        m.isAnnotationPresent(RolesAllowed.class)
                                || m.isAnnotationPresent(PermitAll.class)
                                || m.isAnnotationPresent(io.quarkus.security.Authenticated.class);
                assertTrue(
                        classAnnotated || methodAnnotated,
                        () ->
                                "Missing explicit security annotation on "
                                        + cls.getSimpleName()
                                        + "#"
                                        + m.getName());
            }
        }
    }

    @Test
    void anonymousIsRejectedAcrossProtectedResources() {
        given().when().get("/api/users").then().statusCode(401);
        given().when().get("/api/credentials/device/" + deviceId).then().statusCode(401);
        given().when().get("/api/credentials/" + credentialId + "/reveal").then().statusCode(401);
        given().when().get("/api/settings").then().statusCode(401);
        given().when().get("/api/scanner/progress").then().statusCode(401);
        given().when().get("/api/discovery/modules").then().statusCode(401);
        given().when().get("/api/topology").then().statusCode(401);
        given().when().get("/api/vault/status").then().statusCode(401);
        assertFalse(VaultResource.class.isAnnotationPresent(PermitAll.class));

        // Public endpoints remain reachable
        given().when().get("/api/version").then().statusCode(200);
        given().when().get("/api/settings/public/oidc").then().statusCode(200);
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void viewerCanReadAllowedViewsAndIsForbiddenFromMutationsAndSecrets() {
        // Allowed reads
        given().when().get("/api/devices").then().statusCode(200);
        given().when().get("/api/devices/" + deviceId).then().statusCode(200);
        given().when().get("/api/topology").then().statusCode(200);
        given().when().get("/api/scanner/progress").then().statusCode(200);
        given().when().get("/api/discovery/modules").then().statusCode(200);

        // Forbidden: users, credentials, settings, device mutations, scanner/discovery triggers
        given().when().get("/api/users").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "username",
                                "matrix_hack",
                                "password",
                                "Password123!",
                                "role",
                                "gnm-admin"))
                .when()
                .post("/api/users")
                .then()
                .statusCode(403);

        given().when().get("/api/credentials/device/" + deviceId).then().statusCode(403);
        given().when().get("/api/credentials/" + credentialId + "/reveal").then().statusCode(403);

        given().when().get("/api/settings").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("value", "DETECTION"))
                .when()
                .put("/api/settings/APP_MODE")
                .then()
                .statusCode(403);

        given().contentType(ContentType.JSON)
                .body(Map.of("displayName", "Renamed"))
                .when()
                .put("/api/devices/" + deviceId)
                .then()
                .statusCode(403);
        given().when().delete("/api/devices/" + deviceId).then().statusCode(403);
        given().when().get("/api/devices/out-of-scope").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("confirm", true, "deviceIds", List.of(deviceId)))
                .when()
                .post("/api/devices/out-of-scope/purge")
                .then()
                .statusCode(403);

        given().contentType(ContentType.JSON)
                .when()
                .post("/api/scanner/scan/" + deviceId)
                .then()
                .statusCode(403);
        given().contentType(ContentType.JSON)
                .body("{\"enabled\":false}")
                .when()
                .post("/api/discovery/modules/active-arp-scanner/toggle")
                .then()
                .statusCode(403);
        given().contentType(ContentType.JSON)
                .when()
                .post("/api/discovery/modules/icmp-sweeper/trigger")
                .then()
                .statusCode(403);
    }

    @Test
    @TestSecurity(user = "operator", roles = "gnm-operator")
    void operatorCanOperateDevicesAndCredentialsButCannotRevealOrAdminister() {
        // Allowed: device read + update + credentials list + scanner + discovery
        given().when().get("/api/devices").then().statusCode(200);
        given().contentType(ContentType.JSON)
                .body(Map.of("displayName", "Operator Updated"))
                .when()
                .put("/api/devices/" + deviceId)
                .then()
                .statusCode(200)
                .body("displayName", is("Operator Updated"));

        given().when().get("/api/credentials/device/" + deviceId).then().statusCode(200);
        given().contentType(ContentType.JSON)
                .when()
                .post("/api/scanner/scan/" + deviceId)
                .then()
                .statusCode(202);
        given().contentType(ContentType.JSON)
                .when()
                .post("/api/discovery/modules/icmp-sweeper/trigger")
                .then()
                .statusCode(202);

        // Forbidden: reveal credentials, users, settings, delete device, diagnostics, backup
        given().when().get("/api/credentials/" + credentialId + "/reveal").then().statusCode(403);
        given().when().get("/api/users").then().statusCode(403);
        given().when().get("/api/settings").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("value", "DETECTION"))
                .when()
                .put("/api/settings/APP_MODE")
                .then()
                .statusCode(403);
        given().when().delete("/api/devices/" + deviceId).then().statusCode(403);
        given().when().get("/api/devices/out-of-scope").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("confirm", true, "deviceIds", List.of(deviceId)))
                .when()
                .post("/api/devices/out-of-scope/purge")
                .then()
                .statusCode(403);
        given().when().get("/api/diagnostics").then().statusCode(403);
        given().when().get("/api/devices/out-of-scope").then().statusCode(403);
        given().contentType(ContentType.JSON)
                .body(Map.of("confirm", true, "deviceIds", List.of(deviceId)))
                .when()
                .post("/api/devices/out-of-scope/purge")
                .then()
                .statusCode(403);
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void adminCanRevealCredentialsAndManageSettingsUsersAndDeleteDevice() {
        given().when().get("/api/credentials/" + credentialId + "/reveal").then().statusCode(200);
        given().when().get("/api/users").then().statusCode(200);
        given().when().get("/api/settings").then().statusCode(200);
        given().when().get("/api/devices/out-of-scope").then().statusCode(200);
        given().contentType(ContentType.JSON)
                .body(Map.of("value", "DETECTION"))
                .when()
                .put("/api/settings/APP_MODE")
                .then()
                .statusCode(200);
        given().when().delete("/api/devices/" + deviceId).then().statusCode(204);
    }
}
