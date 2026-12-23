package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

import com.gnm.auth.DynamicOidcTenantResolver;
import com.gnm.model.GlobalSetting;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import io.restassured.http.ContentType;
import jakarta.inject.Inject;
import jakarta.transaction.Transactional;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

@QuarkusTest
class SettingsResourceTest {

    @Inject DynamicOidcTenantResolver oidcResolver;

    @BeforeEach
    @AfterEach
    @Transactional
    void setup() {
        GlobalSetting.deleteAll();
        oidcResolver.invalidateCache();

        GlobalSetting mode = new GlobalSetting();
        mode.key = "APP_MODE";
        mode.value = "DISCOVERY";
        mode.persist();
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testGetAllSettings() {
        given().when()
                .get("/api/settings")
                .then()
                .statusCode(200)
                .body("size()", greaterThanOrEqualTo(1));
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testUpdateSetting() {
        given().contentType(ContentType.JSON)
                .body(Map.of("value", "DETECTION"))
                .when()
                .put("/api/settings/APP_MODE")
                .then()
                .statusCode(200)
                .body("value", is("DETECTION"));
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testGetInterfaces() {
        given().when().get("/api/settings/interfaces").then().statusCode(200);
    }

    @Test
    void testGetPublicOidcSettings() {
        given().when()
                .get("/api/settings/public/oidc")
                .then()
                .statusCode(200)
                .body("enabled", notNullValue());
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void testRejectsUnknownKeyAndInvalidValues() {
        given().contentType(ContentType.JSON)
                .body(Map.of("value", "anything"))
                .when()
                .put("/api/settings/evil.arbitrary.key")
                .then()
                .statusCode(400);

        given().contentType(ContentType.JSON)
                .body(Map.of("value", "http://127.0.0.1:9000/realms/evil"))
                .when()
                .put("/api/settings/oidc.authority.url")
                .then()
                .statusCode(400);

        given().contentType(ContentType.JSON)
                .body(Map.of("value", "INVALID_MODE"))
                .when()
                .put("/api/settings/APP_MODE")
                .then()
                .statusCode(400);

        given().contentType(ContentType.JSON)
                .body(Map.of("value", "0"))
                .when()
                .put("/api/settings/DEVICE_OFFLINE_MISSED_PROBES_THRESHOLD")
                .then()
                .statusCode(400);

        given().contentType(ContentType.JSON)
                .body(Map.of("value", "not-a-cidr"))
                .when()
                .put("/api/settings/gnm.subnet")
                .then()
                .statusCode(400);

        given().contentType(ContentType.JSON)
                .body(Map.of("value", "https://auth.example.com/realms/gnm"))
                .when()
                .put("/api/settings/oidc.authority.url")
                .then()
                .statusCode(200)
                .body("value", is("https://auth.example.com/realms/gnm"));
    }
}
