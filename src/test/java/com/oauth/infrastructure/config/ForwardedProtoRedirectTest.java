package com.oauth.infrastructure.config;

import static org.junit.jupiter.api.Assertions.assertEquals;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;

import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;

/** Detrás del proxy, la redirección al login debe conservar HTTPS. */
@ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = "CONTACT_EMAIL=test")
class ForwardedProtoRedirectTest {

    @LocalServerPort
    private int port;

    @Test
    void redirectsToLoginKeepingTheForwardedProtocol() throws Exception {
        var request = HttpRequest.newBuilder(URI.create("http://localhost:" + port + "/user/me"))
                .header("Accept", "text/html")
                .header("X-Forwarded-Proto", "https")
                .header("X-Forwarded-Host", "auth.example.test")
                .build();

        var response = HttpClient.newHttpClient().send(request, HttpResponse.BodyHandlers.discarding());

        assertEquals(302, response.statusCode());
        assertEquals("https://auth.example.test/login",
                response.headers().firstValue("Location").orElse(null));
    }
}
