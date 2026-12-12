package com.oauth.infrastructure.security.filter;

import java.io.IOException;
import java.util.List;

import org.springframework.core.Ordered;
import org.springframework.core.annotation.Order;
import org.springframework.stereotype.Component;
import org.springframework.util.AntPathMatcher;
import org.springframework.web.filter.OncePerRequestFilter;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.ServletRequestWrapper;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;

/**
 * Lo que llega a través del proxy inverso (con X-Forwarded-For) solo puede usar el login.
 * El resto de endpoints queda para las aplicaciones que llaman por la red interna de Docker.
 */
@Component
@Order(Ordered.HIGHEST_PRECEDENCE)
public class PublicSurfaceFilter extends OncePerRequestFilter {

    private static final List<String> PUBLIC_PATHS = List.of("/", "/login", "/logout", "/connect/logout",
            "/oauth2/authorize", "/invalid-application", "/error", "/favicon.ico",
            "/css/**", "/js/**", "/images/**", "/webjars/**");

    private final AntPathMatcher matcher = new AntPathMatcher();

    @Override
    protected void doFilterInternal(HttpServletRequest request, HttpServletResponse response,
            FilterChain filterChain) throws ServletException, IOException {

        var path = request.getServletPath() + (request.getPathInfo() != null ? request.getPathInfo() : "");

        if (cameThroughProxy(request) && PUBLIC_PATHS.stream().noneMatch(p -> matcher.match(p, path))) {
            response.setStatus(HttpServletResponse.SC_NOT_FOUND);
            return;
        }

        filterChain.doFilter(request, response);
    }

    // ForwardedHeaderFilter oculta las cabeceras, así que se leen de la petición original
    private static boolean cameThroughProxy(HttpServletRequest request) {
        var original = request;
        while (original instanceof ServletRequestWrapper wrapper
                && wrapper.getRequest() instanceof HttpServletRequest inner) {
            original = inner;
        }
        return original.getHeader("X-Forwarded-For") != null;
    }
}
