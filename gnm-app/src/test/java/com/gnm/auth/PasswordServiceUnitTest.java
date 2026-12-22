package com.gnm.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class PasswordServiceUnitTest {

    @Test
    void hashesWithRandomSaltVerifiesAndRejectsMalformedInputs() {
        PasswordService service = new PasswordService();

        String h1 = service.hashPassword("CorrectHorseBatteryStaple!");
        String h2 = service.hashPassword("CorrectHorseBatteryStaple!");

        assertTrue(h1.startsWith("$argon2id$v=19$m=65536,t=3,p=1$"));
        assertNotEquals(h1, h2, "Each hash must use a fresh random salt");
        assertTrue(service.verifyPassword("CorrectHorseBatteryStaple!", h1));
        assertTrue(service.verifyPassword("CorrectHorseBatteryStaple!", h2));
        assertFalse(service.verifyPassword("WrongPassword", h1));

        // Corrupt hash or malformed strings must return false safely
        assertFalse(service.verifyPassword("pw", null));
        assertFalse(service.verifyPassword("pw", ""));
        assertFalse(service.verifyPassword("pw", "$bcrypt$v=1$m=1$abc$def"));
        assertFalse(service.verifyPassword("pw", "$argon2id$v=19$onlyfourparts$salt"));
        assertFalse(service.verifyPassword("pw", "$argon2id$v=19$m=notint,t=3,p=1$AA$AA"));

        String[] parts = h1.split("\\$");
        char first = parts[5].charAt(0);
        String flipped = (first == 'A' ? 'B' : 'A') + parts[5].substring(1);
        assertFalse(
                service.verifyPassword(
                        "CorrectHorseBatteryStaple!",
                        "$argon2id$v=19$" + parts[3] + "$" + parts[4] + "$" + flipped));

        service.verifyDummy("nonexistent");
        service.verifyDummy(null);
    }
}
