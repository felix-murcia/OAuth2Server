package com.oauth.infrastructure.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SigningKeyTest {

    @Test
    void theKeySurvivesARestart(@TempDir Path dir) throws Exception {
        var file = dir.resolve("keys/signing-key.jwk");

        var first = SigningKey.load(file.toString());
        var second = SigningKey.load(file.toString());

        assertEquals(first.getKeyID(), second.getKeyID());
        assertEquals(first.toRSAPublicKey(), second.toRSAPublicKey());
        assertEquals(first.toRSAPrivateKey(), second.toRSAPrivateKey());
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(file)));
    }

    @Test
    void withoutAFileEveryStartGetsANewKey() {
        assertNotEquals(SigningKey.load("").getKeyID(), SigningKey.load("").getKeyID());
    }
}
