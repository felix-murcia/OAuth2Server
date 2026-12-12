package com.oauth.infrastructure.security;

import org.springframework.security.authentication.AuthenticationDetailsSource;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.stereotype.Component;

import com.oauth.infrastructure.output.database.dto.ApplicationDetailsDTO;

import jakarta.servlet.http.HttpServletRequest;

@Component
public class ApplicationAuthenticationDetailsSource
        implements AuthenticationDetailsSource<HttpServletRequest, ApplicationDetailsDTO> {

    private final RequestCache requestCache;

    public ApplicationAuthenticationDetailsSource(RequestCache requestCache) {
        this.requestCache = requestCache;
    }

    @Override
    public ApplicationDetailsDTO buildDetails(HttpServletRequest context) {
        // La autorización que trajo al usuario manda sobre lo que declare el formulario
        var saved = requestCache.getRequest(context, null);
        var requested = saved != null ? saved.getParameterValues("client_id") : null;
        String clientId = requested != null ? requested[0] : (String) context.getAttribute("CLIENT_ID");
        return new ApplicationDetailsDTO(clientId, ClientIp.of(context));
    }
}
