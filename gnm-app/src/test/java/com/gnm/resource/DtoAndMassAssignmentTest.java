package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.is;
import static org.hamcrest.Matchers.nullValue;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.gnm.audit.AuditResource;
import com.gnm.auth.AccessControlResource;
import com.gnm.auth.AccessGrant;
import com.gnm.auth.Permissions;
import com.gnm.model.Credential;
import com.gnm.model.NetworkService;
import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.CredentialType;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.VaultEngine;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import jakarta.persistence.Entity;
import jakarta.transaction.Transactional;
import jakarta.ws.rs.DELETE;
import jakarta.ws.rs.GET;
import jakarta.ws.rs.HeaderParam;
import jakarta.ws.rs.POST;
import jakarta.ws.rs.PUT;
import jakarta.ws.rs.PathParam;
import jakarta.ws.rs.QueryParam;
import jakarta.ws.rs.core.Context;
import java.lang.annotation.Annotation;
import java.lang.reflect.Method;
import java.lang.reflect.Parameter;
import java.lang.reflect.ParameterizedType;
import java.lang.reflect.Type;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import org.jboss.resteasy.reactive.RestForm;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class DtoAndMassAssignmentTest {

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
    @Inject ObjectMapper objectMapper;

    private UUID deviceId;

    @BeforeEach
    @Transactional
    void setup() {
        AccessGrant.deleteAll();
        NetworkService.deleteAll();
        Credential.deleteAll();
        PhysicalDevice.deleteAll();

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
        device.displayName = "DTO Target";
        device.deviceType = DeviceType.SERVER;
        device.firstSeen = Instant.now();
        device.lastSeen = Instant.now();
        device.status = DeviceStatus.ONLINE;
        device.persist();
        deviceId = device.id;

        VaultEngine.EncryptedRecord enc =
                vaultEngine.encrypt("super_secret_pw".getBytes(StandardCharsets.UTF_8));
        Credential cred = new Credential();
        cred.physicalDevice = device;
        cred.label = "SSH";
        cred.credentialType = CredentialType.PASSWORD;
        cred.username = "ops";
        cred.encryptedPayload = enc.ciphertext;
        cred.noncePayload = enc.iv;
        cred.createdAt = Instant.now();
        cred.updatedAt = Instant.now();
        cred.persist();
    }

    @Test
    void noRestEndpointAcceptsOrReturnsJpaEntity() {
        for (Class<?> cls : RESOURCE_CLASSES) {
            for (Method m : cls.getDeclaredMethods()) {
                boolean isEndpoint =
                        m.isAnnotationPresent(GET.class)
                                || m.isAnnotationPresent(POST.class)
                                || m.isAnnotationPresent(PUT.class)
                                || m.isAnnotationPresent(DELETE.class);
                if (!isEndpoint) {
                    continue;
                }
                assertNoEntityType(
                        m.getGenericReturnType(),
                        cls.getSimpleName() + "#" + m.getName() + " return");
                for (Parameter p : m.getParameters()) {
                    if (isFrameworkParam(p)) {
                        continue;
                    }
                    assertNoEntityType(
                            p.getParameterizedType(),
                            cls.getSimpleName() + "#" + m.getName() + " param " + p.getName());
                }
            }
        }
    }

    @Test
    @TestSecurity(user = "operator", roles = "gnm-operator")
    void serviceCreateAndUpdateRejectSshHostKeyMassAssignment() {
        String createdId =
                given().contentType(ContentType.JSON)
                        .body(
                                Map.of(
                                        "label", "SSH",
                                        "serviceType", "SSH",
                                        "protocol", "TCP",
                                        "port", 22,
                                        "sshHostKey", "SHA256:attacker_key",
                                        "sshHostKeyTrusted", true))
                        .when()
                        .post("/api/devices/" + deviceId + "/services")
                        .then()
                        .statusCode(200)
                        .body("sshHostKey", nullValue())
                        .body("sshHostKeyTrusted", is(false))
                        .extract()
                        .path("id");

        UUID svcUuid = UUID.fromString(createdId);
        NetworkService svcAfterCreate = NetworkService.findById(svcUuid);
        assertNull(svcAfterCreate.sshHostKey);
        assertFalse(Boolean.TRUE.equals(svcAfterCreate.sshHostKeyTrusted));

        given().contentType(ContentType.JSON)
                .body(
                        Map.of(
                                "label", "SSH Renamed",
                                "sshHostKey", "SHA256:attacker_key_2",
                                "sshHostKeyTrusted", true))
                .when()
                .put("/api/devices/" + deviceId + "/services/" + createdId)
                .then()
                .statusCode(200)
                .body("label", is("SSH Renamed"))
                .body("sshHostKey", nullValue())
                .body("sshHostKeyTrusted", is(false));

        NetworkService.getEntityManager().clear();
        NetworkService svcAfterUpdate = NetworkService.findById(svcUuid);
        assertNull(svcAfterUpdate.sshHostKey);
        assertFalse(Boolean.TRUE.equals(svcAfterUpdate.sshHostKeyTrusted));
    }

    @Test
    @TestSecurity(user = "viewer", roles = "gnm-viewer")
    void deviceResponsesNeverExposeEncryptedCredentialPayloads() throws Exception {
        String listBody =
                given().when().get("/api/devices").then().statusCode(200).extract().asString();
        assertFalse(
                listBody.contains("encryptedPayload"), "encryptedPayload leaked in device list");
        assertFalse(listBody.contains("noncePayload"), "noncePayload leaked in device list");

        String detailBody =
                given().when()
                        .get("/api/devices/" + deviceId)
                        .then()
                        .statusCode(200)
                        .extract()
                        .asString();
        assertFalse(
                detailBody.contains("encryptedPayload"),
                "encryptedPayload leaked in device detail");
        assertFalse(detailBody.contains("noncePayload"), "noncePayload leaked in device detail");

        Credential c = Credential.findAll().firstResult();
        String serializedCred = objectMapper.writeValueAsString(c);
        assertFalse(serializedCred.contains("encryptedPayload"));
        assertFalse(serializedCred.contains("noncePayload"));
        assertTrue(serializedCred.contains("SSH"));
    }

    private static boolean isFrameworkParam(Parameter p) {
        for (Annotation a : p.getAnnotations()) {
            Class<? extends Annotation> t = a.annotationType();
            if (t == PathParam.class
                    || t == QueryParam.class
                    || t == HeaderParam.class
                    || t == Context.class
                    || t == RestForm.class) {
                return true;
            }
        }
        return false;
    }

    private static void assertNoEntityType(Type type, String location) {
        if (type instanceof Class<?> c) {
            assertFalse(
                    c.isAnnotationPresent(Entity.class),
                    () -> "JPA @Entity " + c.getSimpleName() + " exposed at " + location);
        } else if (type instanceof ParameterizedType pt) {
            assertNoEntityType(pt.getRawType(), location);
            for (Type arg : pt.getActualTypeArguments()) {
                assertNoEntityType(arg, location);
            }
        }
    }
}
