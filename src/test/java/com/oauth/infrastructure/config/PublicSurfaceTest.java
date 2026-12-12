package com.oauth.infrastructure.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;

/** A través del proxy solo se llega al login; la red interna accede a todo. */
@ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "CONTACT_EMAIL=test")
class PublicSurfaceTest {

    @LocalServerPort
    private int port;

    @Test
    void theProxyReachesOnlyTheLoginFlow() throws Exception {
        for (var path : new String[] { "/oauth2/token", "/oauth2/jwks", "/userinfo", "/oauth2/revoke",
                "/oauth2/introspect", "/user/me", "/actuator/health", "/.well-known/openid-configuration",
                "/swagger-ui/index.html" }) {
            assertEquals(404, status(path, true), path);
        }
        for (var path : new String[] { "/login", "/oauth2/authorize", "/css/login.css", "/", "/connect/logout" }) {
            assertNotEquals(404, status(path, true), path);
        }
    }

    @Test
    void theInternalNetworkReachesTheBackendEndpoints() throws Exception {
        for (var path : new String[] { "/oauth2/jwks", "/actuator/health", "/.well-known/openid-configuration" }) {
            assertEquals(200, status(path, false), path);
        }
    }

    private int status(String path, boolean throughProxy) throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
        if (throughProxy) {
            request.header("X-Forwarded-For", "203.0.113.7").header("X-Forwarded-Proto", "https");
        }
        return HttpClient.newHttpClient().send(request.build(), HttpResponse.BodyHandlers.discarding()).statusCode();
    }
}
