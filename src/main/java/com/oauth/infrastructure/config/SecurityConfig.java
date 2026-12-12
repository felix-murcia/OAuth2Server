package com.oauth.infrastructure.config;

import com.oauth.infrastructure.security.AccessAudit;
import com.oauth.infrastructure.security.AppUser;
import com.oauth.infrastructure.security.ApplicationAuthenticationDetailsSource;
import com.oauth.infrastructure.security.CustomUserDetailsService;
import com.oauth.infrastructure.security.filter.ApplicationAccessFilter;
import com.oauth.infrastructure.security.filter.ClientIdExtractorFilter;
import lombok.extern.slf4j.Slf4j;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.http.HttpMethod;
import org.springframework.security.authorization.AuthorizationDecision;
import org.springframework.security.authorization.AuthorizationManager;
import org.springframework.security.web.access.intercept.RequestAuthorizationContext;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configurers.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.authentication.SavedRequestAwareAuthenticationSuccessHandler;
import org.springframework.security.web.context.SecurityContextHolderFilter;
import org.springframework.security.web.csrf.CookieCsrfTokenRepository;
import org.springframework.security.web.csrf.CsrfTokenRequestAttributeHandler;
import org.springframework.security.web.firewall.StrictHttpFirewall;
import org.springframework.security.oauth2.server.authorization.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;

import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.CorsConfigurationSource;
import org.springframework.web.cors.UrlBasedCorsConfigurationSource;

import java.util.Arrays;

@Configuration
@EnableWebSecurity
@Slf4j
public class SecurityConfig {

        private static final String FRAME_POLICY = "frame-ancestors 'none'";

        // Ser administrador de una aplicación no da ningún poder sobre OAuth2Server
        private static final AuthorizationManager<RequestAuthorizationContext> SERVER_ADMINISTRATOR =
                        (authentication, context) -> {
                                var current = authentication.get();
                                return new AuthorizationDecision(current.getPrincipal() instanceof AppUser user
                                                && user.clientId() == null
                                                && current.getAuthorities().stream()
                                                                .anyMatch(role -> "ROLE_ADMIN".equals(role.getAuthority())));
                        };

        private final ApplicationAuthenticationDetailsSource applicationAuthenticationDetailsSource;
        private final ClientIdExtractorFilter clientIdExtractorFilter;

        public SecurityConfig(
                        ApplicationAuthenticationDetailsSource applicationAuthenticationDetailsSource,
                        ClientIdExtractorFilter clientIdExtractorFilter) {
                this.applicationAuthenticationDetailsSource = applicationAuthenticationDetailsSource;
                this.clientIdExtractorFilter = clientIdExtractorFilter;
                log.debug("[SecurityConfig] Initialized");
        }

        @Bean
        public StrictHttpFirewall httpFirewall() {
                var firewall = new StrictHttpFirewall();
                firewall.setAllowSemicolon(true);
                firewall.setAllowUrlEncodedPercent(true);
                firewall.setAllowUrlEncodedSlash(false);
                firewall.setAllowBackSlash(false);
                firewall.setAllowUrlEncodedDoubleSlash(false);
                return firewall;
        }

        @Bean
        public CorsConfigurationSource corsConfigurationSource() {
                var configuration = new CorsConfiguration();

                var allowedOriginsEnv = System.getenv("CORS_ALLOWED_ORIGINS");
                if (allowedOriginsEnv == null || allowedOriginsEnv.isBlank()) {
                        throw new IllegalStateException("CORS_ALLOWED_ORIGINS environment variable is required");
                }
                var allowedOrigins = allowedOriginsEnv.split(",");

                log.info("[SecurityConfig] CORS allowed origins: {}", String.join(", ", allowedOrigins));
                configuration.setAllowedOrigins(Arrays.asList(allowedOrigins));
                configuration.setAllowedMethods(Arrays.asList("GET", "POST", "PUT", "DELETE", "OPTIONS"));
                configuration.setAllowedHeaders(Arrays.asList(
                                "Authorization",
                                "Content-Type",
                                "X-Requested-With",
                                "X-CSRF-TOKEN",
                                "Accept"));
                configuration.setExposedHeaders(Arrays.asList("X-CSRF-TOKEN"));
                configuration.setAllowCredentials(true);
                configuration.setMaxAge(3600L);

                var source = new UrlBasedCorsConfigurationSource();
                source.registerCorsConfiguration("/**", configuration);
                return source;
        }

        @Bean
        @Order(1)
        public SecurityFilterChain authorizationServerSecurityFilterChain(HttpSecurity http,
                        CustomUserDetailsService userDetailsService, AccessAudit audit) throws Exception {
                OAuth2AuthorizationServerConfiguration.applyDefaultSecurity(http);
                http.getConfigurer(OAuth2AuthorizationServerConfigurer.class)
                                .oidc(Customizer.withDefaults());

                http.headers(headers -> headers.contentSecurityPolicy(csp -> csp.policyDirectives(FRAME_POLICY)));

                http.addFilterAfter(new ApplicationAccessFilter(userDetailsService, audit), SecurityContextHolderFilter.class);

                http.exceptionHandling(exceptions -> exceptions
                                .authenticationEntryPoint(new LoginUrlAuthenticationEntryPoint("/login")));

                log.debug("[SecurityConfig] OAuth2 Authorization Server configured");
                return http.build();
        }

        @Bean
        @Order(2)
        public SecurityFilterChain defaultSecurityFilterChain(HttpSecurity http, AccessAudit audit) throws Exception {
                http
                                .addFilterBefore(clientIdExtractorFilter,
                                                org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter.class)
                                .cors(cors -> cors.configurationSource(corsConfigurationSource()))
                                .csrf(csrf -> csrf
                                                .csrfTokenRepository(CookieCsrfTokenRepository.withHttpOnlyFalse())
                                                .csrfTokenRequestHandler(new CsrfTokenRequestAttributeHandler()))
                                .authorizeHttpRequests(authorize -> authorize
                                                .requestMatchers(
                                                                "/css/**",
                                                                "/js/**",
                                                                "/images/**",
                                                                "/webjars/**",
                                                                "/favicon.ico",
                                                                "/error",
                                                                "/invalid-application",
                                                                "/h2-console/**",
                                                                "/login",
                                                                "/oauth2/login",
                                                                "/logout")
                                                .permitAll()
                                                .requestMatchers(HttpMethod.OPTIONS, "/**").permitAll()
                                                .requestMatchers("/actuator/health/**").permitAll()
                                                .requestMatchers("/actuator/**", "/swagger-ui/**", "/swagger-ui.html",
                                                                "/v3/api-docs/**", "/api-docs/**")
                                                .access(SERVER_ADMINISTRATOR)
                                                .requestMatchers("/api/**").authenticated()
                                                .requestMatchers(HttpMethod.POST, "/user").access(SERVER_ADMINISTRATOR)
                                                .requestMatchers("/user/**").authenticated()
                                                .anyRequest().authenticated())
                                .formLogin(form -> form
                                                .loginPage("/login")
                                                .loginProcessingUrl("/login")
                                                .authenticationDetailsSource(applicationAuthenticationDetailsSource)
                                                .successHandler(new SavedRequestAwareAuthenticationSuccessHandler())
                                                .failureUrl("/login?error")
                                                .permitAll())
                                .logout(logout -> logout
                                                .addLogoutHandler((request, response, authentication) -> {
                                                        if (authentication != null) {
                                                                audit.record(AccessAudit.Event.LOGOUT, authentication.getName(),
                                                                                authentication.getPrincipal() instanceof AppUser appUser
                                                                                                ? appUser.clientId()
                                                                                                : null,
                                                                                null);
                                                        }
                                                })
                                                .logoutSuccessUrl("/login?logout=true")
                                                .permitAll())
                                .sessionManagement(session -> session
                                                .sessionFixation().migrateSession()
                                                .invalidSessionUrl("/login"))
                                .headers(headers -> headers
                                                .contentSecurityPolicy(csp -> csp.policyDirectives(FRAME_POLICY)));

                log.debug("[SecurityConfig] Default security configured - ClientIdExtractorFilter added");
                return http.build();
        }
}
