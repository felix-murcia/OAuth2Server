package com.oauth.infrastructure.security;

import java.util.Collection;

import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.userdetails.User;

/** Usuario autenticado junto con la aplicación a la que pertenece. */
public class AppUser extends User {

    private static final long serialVersionUID = 1L;

    private final String clientId;

    public AppUser(String username, String password, boolean enabled,
            Collection<? extends GrantedAuthority> authorities, String clientId) {
        super(username, password, enabled, true, true, true, authorities);
        this.clientId = clientId;
    }

    /** null en las cuentas de administración de OAuth2Server. */
    public String clientId() {
        return clientId;
    }
}
