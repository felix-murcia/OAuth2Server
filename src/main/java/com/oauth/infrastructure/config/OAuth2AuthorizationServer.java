package com.oauth.infrastructure.config;

import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import com.oauth.infrastructure.output.database.persistence.ApplicationRepository;

import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;


@Configuration
public class OAuth2AuthorizationServer {

    @Value("${oauth2.access-token-validity-seconds:3600}")
    private int accessTokenValiditySeconds;

    @Value("${oauth2.refresh-token-validity-seconds:7200}")
    private int refreshTokenValiditySeconds;

    private String issuerUrl;

    public OAuth2AuthorizationServer() {
        issuerUrl = System.getenv("ISSUER_URL") != null ? System.getenv("ISSUER_URL") : "http://localhost:8080";
    }

    @Bean
    public RegisteredClientRepository registeredClientRepository(ApplicationRepository applicationRepository,
            PasswordEncoder passwordEncoder) {
        return new JpaRegisteredClientRepository(applicationRepository, passwordEncoder,
                accessTokenValiditySeconds, refreshTokenValiditySeconds);
    }

    @Bean
    public JWKSource<SecurityContext> jwkSource(@Value("${oauth2.signing-key-file:}") String keyFile) {
        return new ImmutableJWKSet<>(new JWKSet(SigningKey.load(keyFile)));
    }

    @Bean
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
    }

    @Bean
    public JwtEncoder jwtEncoder(JWKSource<SecurityContext> jwkSource) {
        return new NimbusJwtEncoder(jwkSource);
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder()
                .issuer(issuerUrl)
                .authorizationEndpoint("/oauth2/authorize")
                .tokenEndpoint("/oauth2/token")
                .jwkSetEndpoint("/oauth2/jwks")
                .oidcUserInfoEndpoint("/userinfo")
                .oidcClientRegistrationEndpoint("/connect/register")
                .build();
    }
}
