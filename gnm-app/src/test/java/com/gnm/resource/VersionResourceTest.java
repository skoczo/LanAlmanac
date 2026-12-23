package com.gnm.resource;

import static io.restassured.RestAssured.given;
import static org.hamcrest.Matchers.*;

import io.quarkus.test.junit.QuarkusTest;
import org.junit.jupiter.api.Test;

@QuarkusTest
class VersionResourceTest {

    @Test
    void testGetVersion() {
        given().when()
                .get("/api/version")
                .then()
                .statusCode(200)
                .body("status", is("UP"))
                .body("version", notNullValue());
    }
}
