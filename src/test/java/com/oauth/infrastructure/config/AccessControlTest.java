package com.oauth.infrastructure.config;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.CookieManager;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.security.MessageDigest;
import java.time.LocalDateTime;
import java.util.Base64;
import java.util.HashSet;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;
import org.springframework.boot.test.system.CapturedOutput;
import org.springframework.boot.test.system.OutputCaptureExtension;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.test.context.ActiveProfiles;

import com.oauth.infrastructure.output.database.ApplicationJpaEntity;
import com.oauth.infrastructure.output.database.RoleJpaEntity;
import com.oauth.infrastructure.output.database.UserJpaEntity;
import com.oauth.infrastructure.output.database.persistence.AccessAuditRepository;
import com.oauth.infrastructure.output.database.persistence.ApplicationRepository;
import com.oauth.infrastructure.output.database.persistence.RoleRepository;
import com.oauth.infrastructure.output.database.persistence.UserEntityRepository;

/** Cada usuario solo accede a sus aplicaciones y solo un administrador crea usuarios. */
@ExtendWith(OutputCaptureExtension.class)
@ActiveProfiles("test")
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = { "CONTACT_EMAIL=test",
        // El nivel de producción; la CI activa DEBUG
        "logging.level.org.springframework.security=INFO" })
class AccessControlTest {

    private static final String PASSWORD = "secret-12";
    private static final String VERIFIER = "verificador-de-prueba-de-al-menos-43-caracteres";

    @LocalServerPort
    private int port;
    @Autowired
    private UserEntityRepository users;
    @Autowired
    private RoleRepository roles;
    @Autowired
    private ApplicationRepository apps;
    @Autowired
    private PasswordEncoder encoder;
    @Autowired
    private AccessAuditRepository audit;
    @Autowired
    private JdbcTemplate jdbc;
    @Autowired
    private RegisteredClientRepository clients;

    private final CookieManager cookies = new CookieManager();
    private final HttpClient browser = HttpClient.newBuilder().cookieHandler(cookies).build();

    private String own;
    private String other;
    private UserJpaEntity user;
    private ApplicationJpaEntity ownApp;
    private ApplicationJpaEntity otherApp;

    @BeforeEach
    void setUp() {
        var suffix = UUID.randomUUID().toString().substring(0, 8);
        own = "own-" + suffix;
        other = "other-" + suffix;
        ownApp = apps.save(new ApplicationJpaEntity(own, "", own, encoder.encode("s"), callback(own)));
        otherApp = apps.save(new ApplicationJpaEntity(other, "", other, encoder.encode("s"), callback(other)));
        user = member("user-" + suffix, ownApp, PASSWORD);
    }

    @Test
    void secretStoredInPlainTextDoesNotAuthenticate() throws Exception {
        assertEquals(400, token("grant_type=refresh_token&refresh_token=x").statusCode());

        for (var plain : new String[] { "{noop}s", "s" }) {
            ownApp.setClientSecret(plain);
            ownApp = apps.save(ownApp);

            assertEquals(401, token("grant_type=refresh_token&refresh_token=x").statusCode(), plain);
        }
    }

    @Test
    void anApplicationCannotGetTokensWithoutAUser() throws Exception {
        var response = token("grant_type=client_credentials");

        assertEquals(400, response.statusCode(), response.body());
        assertTrue(response.body().contains("unauthorized_client"), response.body());
    }

    @Test
    void unusedScopesCannotBeRequested() throws Exception {
        login(user.getUsername(), asOwn());

        for (var scope : new String[] { "read", "write" }) {
            var target = location(authorize(own, scope));

            assertTrue(target.contains("error=invalid_scope"), target);
        }
    }

    @Test
    void refreshStopsThirtyDaysAfterSigningIn() throws Exception {
        var recent = refresh(signedInDaysAgo(29));
        var old = refresh(signedInDaysAgo(31));

        assertEquals(200, recent.statusCode(), recent.body());
        assertEquals(400, old.statusCode(), old.body());
        assertTrue(old.body().contains("invalid_grant"), old.body());
        assertTrue(trail(user.getUsername()).contains("TOKEN_DENIED|" + own + "|refresh_token"));
    }

    private String signedInDaysAgo(int days) throws Exception {
        cookies.getCookieStore().removeAll();
        var refreshToken = obtainRefreshToken();
        jdbc.update("UPDATE oauth2_authorization SET authorization_code_issued_at = ? WHERE principal_name = ?",
                java.sql.Timestamp.from(java.time.Instant.now().minus(java.time.Duration.ofDays(days))),
                user.getUsername());
        return refreshToken;
    }

    @Test
    void whatIsTypedAsAnUnknownUserIsNotStoredAnywhere(CapturedOutput output) throws Exception {
        var typed = "clave-" + UUID.randomUUID().toString().substring(0, 8);

        // Los últimos intentos quedan bloqueados: tampoco ahí debe aparecer
        for (var attempt = 0; attempt < 7; attempt++) {
            login(typed, asOwn());
        }

        assertTrue(!output.getAll().contains(typed), "el texto tecleado está en los logs");
        assertEquals(0, audit.findByUsernameOrderById(typed).size());
        var unknown = audit.findAll().stream().filter(entry -> own.equals(entry.getClientId())).toList();
        assertEquals(7, unknown.size());
        assertTrue(unknown.stream().allMatch(entry -> entry.getUsername() == null && entry.getIp() != null));
    }

    @Test
    void issuingATokenDoesNotLogTheRoles(CapturedOutput output) throws Exception {
        obtainRefreshToken();

        assertTrue(!output.getAll().contains("ROLE_USER"), "los roles están en los logs");
    }

    @Test
    void suspiciousPathsAreRejected() throws Exception {
        for (var path : new String[] { "/login;x=1", "/login%25" }) {
            assertEquals(400, send(request(path)).statusCode(), path);
        }
    }

    @Test
    void aFailedLoginLogsOneLineWithoutStackTrace(CapturedOutput output) throws Exception {
        loginWith(user.getUsername(), "otra-clave", asOwn());

        assertTrue(output.getAll().contains("Login fallido: Invalid credentials"), "falta el mensaje");
        assertTrue(!output.getAll().contains("\tat "), "el log lleva la traza");
    }

    @Test
    void memberGetsACodeForItsApplication() throws Exception {
        login(user.getUsername(), asOwn());

        assertTrue(location(authorize(own)).startsWith(callback(own) + "?code="));
    }

    @Test
    void memberCanLogInDeclaringItsApplication() throws Exception {
        var response = login(user.getUsername(), "&client_id=" + own);

        assertTrue(!location(response).contains("error"), location(response));
    }

    @Test
    void authorizationWithoutPkceIsRejected() throws Exception {
        login(user.getUsername(), asOwn());

        for (var pkce : new String[] { "", "&code_challenge=" + VERIFIER + "&code_challenge_method=plain" }) {
            var answer = location(send(request(authorizePath(own, "openid") + pkce)));

            assertTrue(answer.startsWith(callback(own) + "?error=invalid_request"), answer);
        }
    }

    @Test
    void codeIsUselessWithoutItsVerifier() throws Exception {
        login(user.getUsername(), asOwn());
        var basic = "Basic " + Base64.getEncoder().encodeToString((own + ":s").getBytes());

        for (var verifier : new String[] { "", "&code_verifier=otro-" + VERIFIER }) {
            var code = find("code=([^&]+)", location(authorize(own)));
            var body = "grant_type=authorization_code&code=" + code + "&redirect_uri=" + callback(own) + verifier;

            assertEquals(400, send(form("/oauth2/token", body).header("Authorization", basic)).statusCode(), verifier);
        }
    }

    @Test
    void sessionDoesNotOpenOtherApplications() throws Exception {
        login(user.getUsername(), asOwn());

        assertTrue(location(authorize(other)).contains("/login"), "debe pedir credenciales");
    }

    @Test
    void disabledUserSessionGetsNoCode() throws Exception {
        login(user.getUsername(), asOwn());
        disable();

        assertEquals(403, authorize(own).statusCode());
    }

    @Test
    void refreshWorksWhileTheUserKeepsAccess() throws Exception {
        var refreshToken = obtainRefreshToken();

        assertEquals(200, refresh(refreshToken).statusCode());
    }

    @Test
    void authorizationsAreStoredInTheDatabase() throws Exception {
        var refreshToken = obtainRefreshToken();

        var stored = new PersistentAuthorizations().authorizationService(jdbc, clients)
                .findByToken(refreshToken, OAuth2TokenType.REFRESH_TOKEN);

        assertTrue(stored != null && stored.getPrincipalName().equals(user.getUsername()), "no está en la base");
    }

    @Test
    void disabledUserCannotRefresh() throws Exception {
        var refreshToken = obtainRefreshToken();
        disable();

        assertEquals(400, refresh(refreshToken).statusCode());
    }

    @Test
    void deletedUserCannotRefresh() throws Exception {
        var refreshToken = obtainRefreshToken();
        users.deleteById(user.getId());

        assertEquals(400, refresh(refreshToken).statusCode());
    }

    @Test
    void ordinaryUserCannotCreateUsers() throws Exception {
        login(user.getUsername(), asOwn());
        var name = "new-" + UUID.randomUUID().toString().substring(0, 8);

        assertEquals(403, createUser(name).statusCode());
        assertTrue(users.findByUsernameAndApplicationIsNull(name).isEmpty());
    }

    @Test
    void administratorCreatesUsersWithEncodedPasswords() throws Exception {
        var adminRole = roles.findByName("ROLE_ADMIN")
                .orElseGet(() -> roles.save(new RoleJpaEntity("ROLE_ADMIN", "admin")));
        var admin = newUser("admin-" + UUID.randomUUID().toString().substring(0, 8), Set.of(adminRole));
        login(admin.getUsername(), "");
        var name = "new-" + UUID.randomUUID().toString().substring(0, 8);

        assertEquals(200, createUser(name).statusCode());
        assertTrue(encoder.matches(PASSWORD, users.findByUsernameAndApplicationIsNull(name).orElseThrow().getPassword()));
    }

    @Test
    void invalidUserDataIsRejected() throws Exception {
        var adminRole = roles.findByName("ROLE_ADMIN")
                .orElseGet(() -> roles.save(new RoleJpaEntity("ROLE_ADMIN", "admin")));
        login(newUser("admin-" + UUID.randomUUID().toString().substring(0, 8), Set.of(adminRole)).getUsername(), "");
        var valid = "{\"username\":\"valid-user\",\"email\":\"v@example.test\",\"fullName\":\"V\",\"password\":\"secret-12\"";

        for (var body : new String[] {
                valid.replace("valid-user", "a b") + "}",
                valid.replace("v@example.test", "no-es-un-email") + "}",
                valid.replace("\"V\"", "\"\"") + "}",
                valid.replace("secret-12", "corta") + "}",
                valid + ",\"password2\":\"otra-distinta\"}" }) {
            assertEquals(400, postUser(body).statusCode(), body);
        }
    }

    @Test
    void pagesCannotBeFramed() throws Exception {
        for (var path : new String[] { "/login", "/.well-known/openid-configuration" }) {
            var headers = send(request(path)).headers();
            assertEquals("DENY", headers.firstValue("X-Frame-Options").orElse(""), path);
            assertEquals("frame-ancestors 'none'", headers.firstValue("Content-Security-Policy").orElse(""), path);
        }
    }

    @Test
    void internalEndpointsAreNotPublic() throws Exception {
        for (var path : new String[] { "/actuator", "/swagger-ui/index.html", "/v3/api-docs", "/cualquier-ruta" }) {
            assertEquals(302, send(request(path)).statusCode(), path);
        }
        assertEquals(200, send(request("/actuator/health")).statusCode());
    }

    @Test
    void ordinaryUserCannotReadInternalEndpoints() throws Exception {
        login(user.getUsername(), asOwn());

        for (var path : new String[] { "/actuator", "/swagger-ui/index.html", "/v3/api-docs" }) {
            assertEquals(403, send(request(path)).statusCode(), path);
        }
    }

    @Test
    void loginWithoutCsrfTokenIsRejected() throws Exception {
        send(request("/login"));
        send(form("/login", "username=" + user.getUsername() + "&password=" + PASSWORD + asOwn()));

        assertTrue(location(authorize(own)).contains("/login"));
    }

    @Test
    void repeatedFailuresBlockTheLogin() throws Exception {
        for (var i = 0; i < 5; i++) {
            var csrf = find("name=\"_csrf\" value=\"([^\"]+)\"", send(request("/login")).body());
            send(form("/login", "username=" + user.getUsername() + "&password=mala&_csrf=" + csrf + asOwn()));
        }

        assertTrue(location(login(user.getUsername(), asOwn())).endsWith("/login?error"));
    }

    @Test
    void userInfoIdentifiesTheUser() throws Exception {
        login(user.getUsername(), asOwn());
        var code = find("code=([^&]+)", location(authorize(own, "openid%20profile%20email")));
        var tokens = token("grant_type=authorization_code&code=" + code + "&redirect_uri=" + callback(own));
        var accessToken = find("\"access_token\":\"([^\"]+)", tokens.body());

        var info = send(request("/userinfo").header("Authorization", "Bearer " + accessToken)).body();

        assertTrue(info.contains("\"preferred_username\":\"" + user.getUsername() + "\""), "falta preferred_username");
        // El identificador no puede ser el email: cambia y se puede reasignar
        assertTrue(info.contains("\"sub\":\"" + user.getId() + "\""), info);
        assertTrue(info.contains("\"email\":\"" + user.getEmail() + "\""), info);
    }

    @Test
    void forgedForwardedAddressesDoNotEvadeTheBlock() throws Exception {
        for (var i = 0; i < 6; i++) {
            var csrf = find("name=\"_csrf\" value=\"([^\"]+)\"", send(request("/login")).body());
            var password = i < 5 ? "mala" : PASSWORD;
            var response = send(form("/login", "username=" + user.getUsername() + "&password=" + password + "&_csrf=" + csrf + asOwn())
                    .header("X-Forwarded-For", "198.51.100." + i).header("CF-Connecting-IP", "203.0.113.9"));
            if (i == 5) {
                assertTrue(location(response).endsWith("/login?error"), location(response));
            }
        }
    }

    @Test
    void grantedAccessLeavesATrail() throws Exception {
        var refreshToken = obtainRefreshToken();
        refresh(refreshToken);
        var csrf = find("name=\"_csrf\" value=\"([^\"]+)\"", send(request("/login")).body());
        send(form("/logout", "_csrf=" + csrf));

        assertEquals(java.util.List.of("LOGIN_OK|" + own + "|null", "ACCESS_GRANTED|" + own + "|null",
                "TOKEN_ISSUED|" + own + "|authorization_code", "TOKEN_ISSUED|" + own + "|refresh_token",
                "LOGOUT|" + own + "|null"), trail(user.getUsername()));
    }

    @Test
    void refusedAccessLeavesATrail() throws Exception {
        var csrf = find("name=\"_csrf\" value=\"([^\"]+)\"", send(request("/login")).body());
        send(form("/login", "username=" + user.getUsername() + "&password=mala&_csrf=" + csrf + asOwn()));
        var refreshToken = obtainRefreshToken();
        disable();
        authorize(own);
        refresh(refreshToken);

        var trail = trail(user.getUsername());
        assertTrue(trail.contains("LOGIN_FAILED|" + own + "|null"), trail.toString());
        assertTrue(trail.contains("ACCESS_DENIED|" + own + "|null"), trail.toString());
        // Con PostgreSQL el trigger ya había anulado el token; H2 no tiene triggers y lo rechaza al usarlo
        assertTrue(trail.contains("TOKENS_REVOKED|" + own + "|null")
                || trail.contains("TOKEN_DENIED|" + own + "|refresh_token"), trail.toString());
    }

    @Test
    void sameNameInTwoApplicationsKeepsSeparatePasswords() throws Exception {
        member(user.getUsername(), otherApp, "otra-distinta");
        authorize(own);

        assertTrue(location(loginWith(user.getUsername(), "otra-distinta", "")).endsWith("/login?error"));
        assertTrue(!location(loginWith(user.getUsername(), PASSWORD, "")).contains("error"));
    }

    @Test
    void loginTakesTheApplicationFromTheSavedRequest() throws Exception {
        authorize(own);

        var response = login(user.getUsername(), "&client_id=" + other);

        assertTrue(location(response).contains("/oauth2/authorize"), location(response));
        assertTrue(location(authorize(own)).startsWith(callback(own) + "?code="));
    }

    @Test
    void userOfAnotherApplicationCannotLogIn() throws Exception {
        authorize(other);

        assertTrue(location(login(user.getUsername(), "")).endsWith("/login?error"));
    }

    @Test
    void blockInOneApplicationDoesNotBlockTheOther() throws Exception {
        member(user.getUsername(), otherApp, "otra-distinta");
        for (var i = 0; i < 5; i++) {
            loginWith(user.getUsername(), "mala", asOwn());
        }

        var response = loginWith(user.getUsername(), "otra-distinta", "&client_id=" + other);

        assertTrue(!location(response).contains("error"), location(response));
    }

    @Test
    void disabledUserCannotLogIn() throws Exception {
        disable();

        assertTrue(location(login(user.getUsername(), asOwn())).endsWith("/login?error"));
    }

    private java.util.List<String> trail(String username) {
        return audit.findByUsernameOrderById(username).stream().map(entry -> {
            // La revocación la anota la base de datos, que no conoce la IP
            assertTrue(entry.getOccurredAt() != null
                    && (entry.getIp() != null || entry.getEvent().equals("TOKENS_REVOKED")), "sin fecha o IP");
            return entry.getEvent() + "|" + entry.getClientId() + "|" + entry.getDetail();
        }).toList();
    }

    @Test
    void applicationAdministratorCannotCreateUsers() throws Exception {
        var adminRole = roles.findByName("ROLE_ADMIN")
                .orElseGet(() -> roles.save(new RoleJpaEntity("ROLE_ADMIN", "admin")));
        var appAdmin = member("boss-" + own, ownApp, PASSWORD);
        appAdmin.setRoles(new HashSet<>(Set.of(adminRole)));
        users.save(appAdmin);
        login(appAdmin.getUsername(), asOwn());
        var name = "new-" + UUID.randomUUID().toString().substring(0, 8);

        assertEquals(403, createUser(name).statusCode());
        assertEquals(403, send(request("/actuator")).statusCode());
    }

    @Test
    void administratorCreatesAUserForAnApplication() throws Exception {
        var adminRole = roles.findByName("ROLE_ADMIN")
                .orElseGet(() -> roles.save(new RoleJpaEntity("ROLE_ADMIN", "admin")));
        var admin = newUser("admin-" + UUID.randomUUID().toString().substring(0, 8), Set.of(adminRole));
        login(admin.getUsername(), "");
        var name = "new-" + UUID.randomUUID().toString().substring(0, 8);
        var body = "{\"username\":\"" + name + "\",\"email\":\"" + name
                + "@example.test\",\"fullName\":\"N\",\"password\":\"" + PASSWORD + "\",\"clientId\":\"";

        assertEquals(400, postUser(body + "no-existe\"}").statusCode());
        assertEquals(200, postUser(body + own + "\"}").statusCode());
        assertTrue(users.findByUsernameAndApplicationClientId(name, own).isPresent());
    }

    private UserJpaEntity newUser(String name, Set<RoleJpaEntity> userRoles) {
        return users.save(new UserJpaEntity(name, name + "@example.test", encoder.encode(PASSWORD), name, true,
                new HashSet<>(userRoles), LocalDateTime.now(), LocalDateTime.now()));
    }

    private UserJpaEntity member(String name, ApplicationJpaEntity app, String password) {
        var member = new UserJpaEntity(name, name + "@example.test", encoder.encode(password), name, true,
                new HashSet<>(), LocalDateTime.now(), LocalDateTime.now());
        member.setApplication(app);
        return users.save(member);
    }

    private String asOwn() {
        return "&client_id=" + own;
    }

    private void disable() {
        var stored = users.findById(user.getId()).orElseThrow();
        stored.setEnabled(false);
        users.save(stored);
    }

    private static String callback(String app) {
        return "http://localhost:3000/" + app;
    }

    private HttpRequest.Builder request(String path) {
        return HttpRequest.newBuilder(URI.create("http://localhost:" + port + path));
    }

    private HttpResponse<String> send(HttpRequest.Builder builder) throws Exception {
        return browser.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private static String location(HttpResponse<String> response) {
        return response.headers().firstValue("Location").orElse("");
    }

    private HttpRequest.Builder form(String path, String body) {
        return request(path).header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(body));
    }

    private HttpResponse<String> login(String username, String extra) throws Exception {
        return loginWith(username, PASSWORD, extra);
    }

    private HttpResponse<String> loginWith(String username, String password, String extra) throws Exception {
        var csrf = find("name=\"_csrf\" value=\"([^\"]+)\"", send(request("/login")).body());
        return send(form("/login", "username=" + username + "&password=" + password + "&_csrf=" + csrf + extra));
    }

    private HttpResponse<String> authorize(String app) throws Exception {
        return authorize(app, "openid");
    }

    private HttpResponse<String> authorize(String app, String scope) throws Exception {
        return send(request(authorizePath(app, scope) + "&code_challenge=" + challenge() + "&code_challenge_method=S256"));
    }

    private static String authorizePath(String app, String scope) {
        return "/oauth2/authorize?response_type=code&scope=" + scope + "&state=x&client_id=" + app
                + "&redirect_uri=" + callback(app);
    }

    private static String challenge() throws Exception {
        var digest = MessageDigest.getInstance("SHA-256").digest(VERIFIER.getBytes());
        return Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
    }

    private HttpResponse<String> token(String body) throws Exception {
        var basic = "Basic " + Base64.getEncoder().encodeToString((own + ":s").getBytes());
        var pkce = body.startsWith("grant_type=authorization_code") ? "&code_verifier=" + VERIFIER : "";
        return send(form("/oauth2/token", body + pkce).header("Authorization", basic));
    }

    private String obtainRefreshToken() throws Exception {
        login(user.getUsername(), asOwn());
        var code = find("code=([^&]+)", location(authorize(own)));
        var response = token("grant_type=authorization_code&code=" + code + "&redirect_uri=" + callback(own));
        return find("\"refresh_token\":\"([^\"]+)", response.body());
    }

    private HttpResponse<String> refresh(String refreshToken) throws Exception {
        return token("grant_type=refresh_token&refresh_token=" + refreshToken);
    }

    private HttpResponse<String> createUser(String name) throws Exception {
        return postUser("{\"username\":\"" + name + "\",\"email\":\"" + name
                + "@example.test\",\"fullName\":\"N\",\"password\":\"" + PASSWORD + "\"}");
    }

    private HttpResponse<String> postUser(String body) throws Exception {
        var csrf = find("name=\"_csrf\" value=\"([^\"]+)\"", send(request("/login")).body());
        return send(request("/user").header("Content-Type", "application/json").header("X-XSRF-TOKEN", csrf)
                .POST(HttpRequest.BodyPublishers.ofString(body)));
    }

    private static String find(String regex, String text) {
        var matcher = Pattern.compile(regex).matcher(text);
        assertTrue(matcher.find(), "No se encontró " + regex);
        return matcher.group(1);
    }
}
