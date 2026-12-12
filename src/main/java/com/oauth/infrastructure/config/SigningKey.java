package com.oauth.infrastructure.config;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.text.ParseException;
import java.util.UUID;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;

/** Clave RSA con la que se firman los tokens. */
final class SigningKey {

    private SigningKey() {
    }

    /**
     * Lee la clave del archivo y la crea la primera vez. Sin archivo configurado la
     * clave solo vive hasta el siguiente arranque.
     */
    static RSAKey load(String file) {
        try {
            if (file.isBlank()) {
                return generate();
            }
            var path = Path.of(file).toAbsolutePath();
            if (Files.notExists(path)) {
                Files.createDirectories(path.getParent());
                // createTempFile crea el archivo con permisos rw-------
                var temp = Files.createTempFile(path.getParent(), "key", ".tmp");
                Files.writeString(temp, generate().toJSONString());
                Files.move(temp, path, StandardCopyOption.ATOMIC_MOVE);
            }
            return RSAKey.parse(Files.readString(path));
        } catch (IOException ex) {
            throw new UncheckedIOException("No se puede leer la clave de firma " + file, ex);
        } catch (ParseException | JOSEException ex) {
            throw new IllegalStateException("Clave de firma no válida " + file, ex);
        }
    }

    private static RSAKey generate() throws JOSEException {
        return new RSAKeyGenerator(2048).keyID(UUID.randomUUID().toString()).generate();
    }
}
