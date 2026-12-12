package com.oauth.infrastructure.security.filter;

import java.io.IOException;

import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.util.matcher.AntPathRequestMatcher;
import org.springframework.security.web.util.matcher.RequestMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import com.oauth.infrastructure.security.AccessAudit;
import com.oauth.infrastructure.security.AppUser;
import org.springframework.security.core.context.SecurityContextHolder;
import com.oauth.infrastructure.security.AccessAudit.Event;
import com.oauth.infrastructure.security.CustomUserDetailsService;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/** Impide emitir códigos para aplicaciones en las que el usuario de la sesión no está dado de alta. */
public class ApplicationAccessFilter extends OncePerRequestFilter {

    private final RequestMatcher authorizationEndpoint = new AntPathRequestMatcher("/oauth2/authorize");
    private final CustomUserDetailsService userDetailsService;

    private final AccessAudit audit;

    public ApplicationAccessFilter(CustomUserDetailsService userDetailsService, AccessAudit audit) {
        this.audit = audit;
        this.userDetailsService = userDetailsService;
    }

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        var authentication = SecurityContextHolder.getContext().getAuthentication();
        var clientId = request.getParameter("client_id");

        if (!authorizationEndpoint.matches(request) || clientId == null
                || authentication == null || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            filterChain.doFilter(request, response);
            return;
        }

        // La sesión es de otra aplicación: hay que volver a identificarse
        if (!(authentication.getPrincipal() instanceof AppUser appUser) || !clientId.equals(appUser.clientId())) {
            SecurityContextHolder.clearContext();
            filterChain.doFilter(request, response);
            return;
        }

        if (!userDetailsService.canAccess(authentication.getName(), clientId)) {
            audit.record(Event.ACCESS_DENIED, authentication.getName(), clientId, null);
            response.sendError(HttpServletResponse.SC_FORBIDDEN, "No tienes acceso a esta aplicación");
            return;
        }

        filterChain.doFilter(request, response);

        var location = response.getHeader("Location");
        if (location != null && (location.contains("?code=") || location.contains("&code="))) {
            audit.record(Event.ACCESS_GRANTED, authentication.getName(), clientId, null);
        }
    }
}
