package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

@QuarkusTest
class SecurityHeadersTest {

    @Test
    void responsesIncludeHardenedCspAndSecurityHeadersAndPropagateRequestId() {
        given().header("X-Request-ID", "trace-gnm-104")
                .when()
                .get("/api/version")
                .then()
                .statusCode(200)
                .header("X-Request-ID", equalTo("trace-gnm-104"))
                .header("X-Content-Type-Options", equalTo("nosniff"))
                .header("Referrer-Policy", equalTo("no-referrer"))
                .header("X-Frame-Options", equalTo("DENY"))
                .header("Content-Security-Policy", containsString("frame-ancestors 'none'"))
                .header("Content-Security-Policy", containsString("default-src 'self'"));

        given().when()
                .get("/api/version")
                .then()
                .statusCode(200)
                .header("X-Request-ID", notNullValue());
    }
}
