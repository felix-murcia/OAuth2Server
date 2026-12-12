package com.oauth.infrastructure.config;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationCode;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2ErrorCodes;

import java.time.Duration;
import java.time.Instant;
import java.util.Set;
import java.util.stream.Collectors;

import com.oauth.infrastructure.input.UserServiceAdapter;
import com.oauth.infrastructure.security.AccessAudit;
import com.oauth.infrastructure.security.AccessAudit.Event;
import com.oauth.infrastructure.security.AppUser;
import com.oauth.infrastructure.security.CustomUserDetailsService;

@Configuration
@Slf4j
public class CustomTokenConfig {

    private final UserServiceAdapter userServiceAdapter;

    private final CustomUserDetailsService userDetailsService;

    private final AccessAudit audit;
    private final Duration maxSession;

    public CustomTokenConfig(UserServiceAdapter userServiceAdapter, CustomUserDetailsService userDetailsService,
            AccessAudit audit, @Value("${oauth2.max-session-days:30}") int maxSessionDays) {
        this.maxSession = Duration.ofDays(maxSessionDays);
        this.audit = audit;
        this.userServiceAdapter = userServiceAdapter;
        this.userDetailsService = userDetailsService;
    }

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer() {
        return context -> {

            log.info("==== TOKEN CUSTOMIZER LOGGING ====");
            log.info("Token Type: {}", context.getTokenType().getValue());
            log.info("Principal Class: {}", context.getPrincipal().getClass().getName());
            log.info("Principal Name: {}", context.getPrincipal().getName());
            log.info("Authorities in Principal: {}", context.getPrincipal().getAuthorities());
            log.info("====================================");

            // Procesar id_token y access_token
            if (!"access_token".equals(context.getTokenType().getValue()) && 
                !"id_token".equals(context.getTokenType().getValue())) {
                log.debug("Ignorando token type: {}", context.getTokenType().getValue());
                return;
            }

            var username = context.getPrincipal().getName();

            var clientId = context.getRegisteredClient().getClientId();
            var grant = context.getAuthorizationGrantType().getValue();
            var machine = AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType());

            // Al canjear el código y al renovar: el usuario debe conservar el acceso
            if (!machine && !(context.getPrincipal().getPrincipal() instanceof AppUser appUser
                    && clientId.equals(appUser.clientId())
                    && userDetailsService.canAccess(username, clientId))) {
                audit.record(Event.TOKEN_DENIED, username, clientId, grant);
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
            }

            // Renovar no alarga el acceso sin fin: pasado el plazo hay que volver a poner la contraseña
            if (AuthorizationGrantType.REFRESH_TOKEN.equals(context.getAuthorizationGrantType())
                    && signedInBefore(context, Instant.now().minus(maxSession))) {
                audit.record(Event.TOKEN_DENIED, username, clientId, grant);
                throw new OAuth2AuthenticationException(OAuth2ErrorCodes.INVALID_GRANT);
            }

            // Buscar usuario
            var user = machine ? null : userServiceAdapter.findByUsername(username, clientId).orElse(null);

            if (user != null) {
                var email = user.email();
                var name = user.fullName() != null ? user.fullName() : username;

                // Añadir claims directamente
                context.getClaims().claim("sub", String.valueOf(user.id()));
                context.getClaims().claim("email", email);
                context.getClaims().claim("name", name);
                context.getClaims().claim("preferred_username", username);

            } else {
                log.debug("Usuario NO encontrado en BD!");
            }

            // Añadir roles
            Set<String> authorities = context.getPrincipal().getAuthorities().stream()
                    .map(GrantedAuthority::getAuthority)
                    .collect(Collectors.toSet());
            context.getClaims().claim("roles", authorities);

            if ("access_token".equals(context.getTokenType().getValue())) {
                audit.record(Event.TOKEN_ISSUED, machine ? null : username, clientId, grant);
            }
        };
    }

    // El código se emite al entrar y sigue en la autorización durante todas las renovaciones
    private static boolean signedInBefore(JwtEncodingContext context, Instant limit) {
        var authorization = context.getAuthorization();
        var code = authorization == null ? null : authorization.getToken(OAuth2AuthorizationCode.class);
        return code == null || code.getToken().getIssuedAt().isBefore(limit);
    }
}
