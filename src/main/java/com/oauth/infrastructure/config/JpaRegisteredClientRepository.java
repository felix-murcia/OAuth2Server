package com.oauth.infrastructure.config;

import com.oauth.infrastructure.output.database.persistence.ApplicationRepository;
import com.oauth.infrastructure.output.database.ApplicationJpaEntity;

import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;

import java.time.Duration;

@Slf4j
public class JpaRegisteredClientRepository implements RegisteredClientRepository {

    private final ApplicationRepository applicationRepository;
    private final int accessTokenValiditySeconds;
    private final int refreshTokenValiditySeconds;

    public JpaRegisteredClientRepository(ApplicationRepository applicationRepository,
            int accessTokenValiditySeconds,
            int refreshTokenValiditySeconds) {
        this.applicationRepository = applicationRepository;
        this.accessTokenValiditySeconds = accessTokenValiditySeconds;
        this.refreshTokenValiditySeconds = refreshTokenValiditySeconds;
    }

    @Override
    public void save(RegisteredClient registeredClient) {
        // Secrets are managed via DB migrations; encoding upgrades are intentionally
        // ignored
    }

    @Override
    public RegisteredClient findById(String id) {
        return applicationRepository.findByClientId(id)
                .filter(this::hasHashedSecret)
                .map(this::toRegisteredClient)
                .orElse(null);
    }

    @Override
    public RegisteredClient findByClientId(String clientId) {
        return applicationRepository.findByClientId(clientId)
                .filter(this::hasHashedSecret)
                .map(this::toRegisteredClient)
                .orElse(null);
    }

    // Un cliente con el secreto sin cifrar se trata como inexistente
    private boolean hasHashedSecret(ApplicationJpaEntity app) {
        var hashed = app.getClientSecret().startsWith("{bcrypt}");
        if (!hashed) {
            log.warn("La aplicación '{}' no tiene el secreto cifrado con BCrypt y se ignora", app.getClientId());
        }
        return hashed;
    }

    private RegisteredClient toRegisteredClient(ApplicationJpaEntity app) {

        var builder = RegisteredClient.withId(app.getClientId())
                .clientId(app.getClientId())
                .clientSecret(app.getClientSecret())
                .authorizationGrantType(AuthorizationGrantType.AUTHORIZATION_CODE)
                .authorizationGrantType(AuthorizationGrantType.REFRESH_TOKEN)
                .authorizationGrantType(AuthorizationGrantType.CLIENT_CREDENTIALS)
                .scope("openid")
                .scope("profile")
                .scope("email")
                .scope("read")
                .scope("write")
                .clientSettings(ClientSettings.builder()
                        .requireAuthorizationConsent(false)
                        .requireProofKey(true)
                        .build())
                .tokenSettings(TokenSettings.builder()
                        .accessTokenTimeToLive(Duration.ofSeconds(accessTokenValiditySeconds))
                        .refreshTokenTimeToLive(Duration.ofSeconds(refreshTokenValiditySeconds))
                        .reuseRefreshTokens(false)
                        .build());

        if (app.getRedirectUri() != null && !app.getRedirectUri().isBlank()) {
            builder.redirectUri(app.getRedirectUri());
        }

        return builder.build();
    }
}
