package com.oauth.infrastructure.security;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.security.authentication.AuthenticationProvider;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.AuthenticationException;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Component;
import org.springframework.util.StringUtils;

import com.oauth.infrastructure.output.database.dto.ApplicationDetailsDTO;
import com.oauth.infrastructure.security.AccessAudit.Event;

@Component
public class AppAwareAuthenticationProvider implements AuthenticationProvider {

    private static final Logger log = LoggerFactory.getLogger(AppAwareAuthenticationProvider.class);

    private final CustomUserDetailsService userDetailsService;
    private final PasswordEncoder passwordEncoder;
    private final String decoyHash;

    private final LoginAttemptLimiter limiter;
    private final AccessAudit audit;

    public AppAwareAuthenticationProvider(
            CustomUserDetailsService userDetailsService,
            PasswordEncoder passwordEncoder,
            LoginAttemptLimiter limiter,
            AccessAudit audit) {
        this.limiter = limiter;
        this.audit = audit;
        this.userDetailsService = userDetailsService;
        this.passwordEncoder = passwordEncoder;
        this.decoyHash = passwordEncoder.encode(java.util.UUID.randomUUID().toString());
    }

    @Override
    public Authentication authenticate(Authentication authentication) throws AuthenticationException {

        var username = authentication.getName();
        var password = authentication.getCredentials() != null ? authentication.getCredentials().toString() : "null";

        // ========== DETALLES DE AUTENTICACIÓN ==========
        var details = authentication.getDetails();

        if (details != null) {

            // Si es un Map, mostrar solo las keys (no valores para evitar exponer datos
            // sensibles)
            if (details instanceof java.util.Map) {
                java.util.Map<?, ?> map = (java.util.Map<?, ?>) details;
                log.debug("Authentication details keys: {}", map.keySet());
            }
        }

        // ========== EXTRACCIÓN DE CLIENT_ID ==========
        var application = extractClientId(authentication);

        var ip = details instanceof ApplicationDetailsDTO appDetails ? appDetails.remoteAddress() : "";
        var attemptKey = username.toLowerCase(java.util.Locale.ROOT) + "|" + application + "|" + ip;
        if (limiter.isBlocked(attemptKey)) {
            // Solo se anotan nombres que existen: en ese campo se puede teclear una contraseña por error
            var known = userDetailsService.exists(username, StringUtils.hasText(application) ? application : null);
            audit.record(Event.LOGIN_BLOCKED, known ? username : null, application, null);
            log.warn("Login bloqueado por exceso de intentos desde {}", ip);
            throw new BadCredentialsException("Invalid credentials");
        }

        try {
            var user = userDetailsService.loadUser(username, StringUtils.hasText(application) ? application : null);

            var passwordMatches = passwordEncoder.matches(password, user.getPassword());

            if (!passwordMatches || !user.isEnabled()) {
                throw new BadCredentialsException("Invalid credentials");
            }

            limiter.succeeded(attemptKey);
            audit.record(Event.LOGIN_OK, username, application, null);

            var authenticatedToken = new UsernamePasswordAuthenticationToken(user, null, user.getAuthorities());
            authenticatedToken.setDetails(authentication.getDetails());

            log.debug("Token de autenticación creado exitosamente");

            return authenticatedToken;

        } catch (UsernameNotFoundException e) {
            // Comparar igualmente: responder antes delataría que el usuario no existe
            passwordEncoder.matches(password, decoyHash);
            limiter.failed(attemptKey);
            audit.record(Event.LOGIN_FAILED, null, application, "usuario desconocido");
            throw new BadCredentialsException("Invalid credentials");
        } catch (BadCredentialsException e) {
            limiter.failed(attemptKey);
            audit.record(Event.LOGIN_FAILED, username, application, null);
            log.warn("Login fallido: {}", e.getMessage());
            throw e;
        } catch (Exception e) {
            limiter.failed(attemptKey);
            audit.record(Event.LOGIN_FAILED, username, application, null);
            log.error("Error inesperado durante autenticación: {}", e.getMessage(), e);
            throw new BadCredentialsException("Authentication failed: " + e.getMessage());
        }
    }

    private String extractClientId(Authentication authentication) {
        Object details = authentication.getDetails();

        // Caso 1: Es ApplicationDetails
        if (details instanceof ApplicationDetailsDTO appDetails) {
            var clientId = appDetails.clientId();
            log.debug("Extracted clientId from ApplicationDetails");
            return clientId;
        }

        // Caso 2: Es un Map (posiblemente de Spring)
        if (details instanceof java.util.Map) {
            java.util.Map<?, ?> map = (java.util.Map<?, ?>) details;
            var clientId = map.get("client_id");
            if (clientId != null) {
                log.debug("Extracted clientId from Map");
                return clientId.toString();
            }
        }

        // Caso 3: Es un String
        if (details instanceof String) {
            log.debug("Details is a String, not ApplicationDetails");
            // Podría ser el client_id directamente
            return (String) details;
        }

        log.debug("No se pudo extraer clientId. Details class: {}",
                details != null ? details.getClass().getName() : "null");
        return null;
    }

    @Override
    public boolean supports(Class<?> authentication) {
        var supports = UsernamePasswordAuthenticationToken.class.isAssignableFrom(authentication);
        log.debug("AppAwareAuthenticationProvider.supports({}) = {}", authentication.getSimpleName(), supports);
        return supports;
    }
}