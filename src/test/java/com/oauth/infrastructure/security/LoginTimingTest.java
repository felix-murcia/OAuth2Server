package com.oauth.infrastructure.security;

import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.argThat;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.spy;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import org.junit.jupiter.api.Test;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.userdetails.UsernameNotFoundException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;

/** El tiempo de respuesta no debe delatar qué usuarios existen. */
class LoginTimingTest {

    @Test
    void anUnknownUserCostsAsMuchAsAWrongPassword() {
        var users = mock(CustomUserDetailsService.class);
        when(users.loadUser("nadie", null)).thenThrow(new UsernameNotFoundException("nadie"));
        PasswordEncoder encoder = spy(new BCryptPasswordEncoder());
        var provider = new AppAwareAuthenticationProvider(users, encoder, new LoginAttemptLimiter(),
                mock(AccessAudit.class));

        assertThrows(BadCredentialsException.class, () -> provider
                .authenticate(new UsernamePasswordAuthenticationToken("nadie", "lo-que-sea")));

        verify(encoder).matches(eq("lo-que-sea"), argThat(hash -> hash.startsWith("$2a$10$")));
    }
}
