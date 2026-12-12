package com.oauth.infrastructure.security;

import java.util.stream.Collectors;

import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.core.userdetails.UserDetails;
import org.springframework.security.core.userdetails.UserDetailsService;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.stereotype.Service;

import com.oauth.application.in.GetUserUseCase;
import com.oauth.domain.UserDomain;

/** Cada usuario se identifica por su nombre y la aplicación a la que pertenece. */
@Service
public class CustomUserDetailsService implements UserDetailsService {

    private final GetUserUseCase getUserUseCase;

    public CustomUserDetailsService(GetUserUseCase getUserUseCase) {
        this.getUserUseCase = getUserUseCase;
    }

    /** Sin aplicación solo se encuentran las cuentas de administración. */
    @Override
    public UserDetails loadUserByUsername(String username) throws UsernameNotFoundException {
        return loadUser(username, null);
    }

    public AppUser loadUser(String username, String clientId) throws UsernameNotFoundException {
        return getUserUseCase.findByUsername(username, clientId)
                .map(this::toUserDetails)
                .orElseThrow(() -> new UsernameNotFoundException("Usuario no encontrado: " + username));
    }

    public boolean exists(String username, String clientId) {
        return getUserUseCase.findByUsername(username, clientId).isPresent();
    }

    /** El usuario sigue existiendo y habilitado en esa aplicación. */
    public boolean canAccess(String username, String clientId) {
        return getUserUseCase.findByUsername(username, clientId).map(UserDomain::enabled).orElse(false);
    }

    private AppUser toUserDetails(UserDomain user) {
        return new AppUser(user.username(), user.password(), user.enabled(),
                user.roles().stream().map(SimpleGrantedAuthority::new).collect(Collectors.toList()),
                user.clientId());
    }
}
