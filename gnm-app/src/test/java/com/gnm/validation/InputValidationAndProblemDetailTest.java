package com.gnm.validation;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.not;
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertThrows;

import com.gnm.model.PhysicalDevice;
import com.gnm.model.enums.DeviceStatus;
import com.gnm.model.enums.DeviceType;
import com.gnm.service.SubnetFilter;
import io.quarkus.narayana.jta.QuarkusTransaction;
import io.quarkus.test.junit.QuarkusTest;
import io.quarkus.test.security.TestSecurity;
import jakarta.inject.Inject;
import java.time.Instant;
import java.util.Map;
import java.util.UUID;
import org.junit.jupiter.api.Test;

@QuarkusTest
class InputValidationAndProblemDetailTest {

    @Inject SubnetFilter subnetFilter;

    @Test
    void networkValidatorsRejectOptionInjectionAndOutOfSubnetTargets() {
        assertDoesNotThrow(() -> NetworkValidators.requireValidIp("192.168.1.50"));
        assertDoesNotThrow(() -> NetworkValidators.requireIpInSubnet("192.168.1.50", subnetFilter));

        assertThrows(IllegalArgumentException.class, () -> NetworkValidators.requireValidIp("-f"));
        assertThrows(
                IllegalArgumentException.class,
                () -> NetworkValidators.requireValidIp("../etc/passwd"));
        assertThrows(
                IllegalArgumentException.class,
                () -> NetworkValidators.requireValidIp("192.168.1.1;id"));
        assertThrows(
                IllegalArgumentException.class,
                () -> NetworkValidators.requireValidIp("not-an-ip-host"));
        assertThrows(
                IllegalArgumentException.class,
                () -> NetworkValidators.requireIpInSubnet("10.99.99.99", subnetFilter));
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void malformedJsonReturnsRfc7807ProblemDetailWithoutStackTrace() {
        given().contentType("application/json")
                .body("{malformed")
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(400)
                .contentType(containsString("application/problem+json"))
                .body("status", equalTo(400))
                .body("title", equalTo("Malformed Request"))
                .body(not(containsString("com.fasterxml.jackson")))
                .body(not(containsString("Exception")));
    }

    @Test
    void loginRejectsOversizedPasswordToPreventHashDos() {
        String hugePassword = "A".repeat(129);
        given().contentType("application/json")
                .body(Map.of("username", "admin", "password", hugePassword))
                .when()
                .post("/api/auth/login")
                .then()
                .statusCode(400)
                .contentType(containsString("application/problem+json"))
                .body("status", equalTo(400))
                .body(not(containsString(hugePassword)));
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void discoverRejectsFlagInjectionAndInvalidIpsWithProblemDetail() {
        for (String badIp : new String[] {"-f", "--help", "../etc/passwd", "evil.host.local", ""}) {
            given().contentType("application/json")
                    .body(Map.of("ipAddress", badIp))
                    .when()
                    .post("/api/devices/discover")
                    .then()
                    .statusCode(400)
                    .contentType(containsString("application/problem+json"))
                    .body("status", equalTo(400));
        }
    }

    @Test
    @TestSecurity(user = "admin", roles = "gnm-admin")
    void credentialsAndUsersRejectWrongTypesAndOversizedInputs() {
        UUID devId =
                QuarkusTransaction.requiringNew()
                        .call(
                                () -> {
                                    PhysicalDevice d = new PhysicalDevice();
                                    d.displayName = "val-dev";
                                    d.deviceType = DeviceType.SERVER;
                                    d.status = DeviceStatus.ONLINE;
                                    d.firstSeen = Instant.now();
                                    d.lastSeen = Instant.now();
                                    d.persist();
                                    return d.id;
                                });

        given().contentType("application/json")
                .body("{\"port\":\"not-a-number\"}")
                .when()
                .post("/api/credentials/device/" + devId)
                .then()
                .statusCode(400)
                .contentType(containsString("application/problem+json"))
                .body("status", equalTo(400));

        given().contentType("application/json")
                .body(Map.of("username", "", "password", "S".repeat(130)))
                .when()
                .post("/api/users")
                .then()
                .statusCode(400)
                .contentType(containsString("application/problem+json"))
                .body("status", equalTo(400));
    }
}
