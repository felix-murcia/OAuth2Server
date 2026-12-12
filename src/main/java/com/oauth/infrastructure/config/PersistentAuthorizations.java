package com.oauth.infrastructure.config;

import java.io.IOException;
import java.util.Set;

import com.fasterxml.jackson.annotation.JsonAutoDetect;
import com.fasterxml.jackson.annotation.JsonTypeInfo;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.annotation.JsonDeserialize;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.jackson2.SecurityJackson2Modules;
import org.springframework.security.oauth2.server.authorization.JdbcOAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.OAuth2AuthorizationService;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.jackson2.OAuth2AuthorizationServerJackson2Module;

import com.oauth.infrastructure.output.database.dto.ApplicationDetailsDTO;
import com.oauth.infrastructure.security.AppUser;

/** Guarda códigos y tokens en la base de datos. */
@Configuration
public class PersistentAuthorizations {

    @Bean
    public OAuth2AuthorizationService authorizationService(JdbcTemplate jdbc, RegisteredClientRepository clients) {
        var mapper = new ObjectMapper();
        mapper.registerModules(SecurityJackson2Modules.getModules(getClass().getClassLoader()));
        mapper.registerModule(new OAuth2AuthorizationServerJackson2Module());
        // Jackson solo reconstruye las clases propias que estén declaradas aquí
        mapper.addMixIn(AppUser.class, AppUserMixin.class);
        mapper.addMixIn(ApplicationDetailsDTO.class, DetailsMixin.class);

        var service = new JdbcOAuth2AuthorizationService(jdbc, clients);
        var rowMapper = new JdbcOAuth2AuthorizationService.OAuth2AuthorizationRowMapper(clients);
        rowMapper.setObjectMapper(mapper);
        service.setAuthorizationRowMapper(rowMapper);
        var parametersMapper = new JdbcOAuth2AuthorizationService.OAuth2AuthorizationParametersMapper();
        parametersMapper.setObjectMapper(mapper);
        service.setAuthorizationParametersMapper(parametersMapper);
        return service;
    }

    // Sin deserializador propio Jackson hereda el de User y se pierde la aplicación
    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
    @JsonAutoDetect(fieldVisibility = JsonAutoDetect.Visibility.ANY, getterVisibility = JsonAutoDetect.Visibility.NONE,
            isGetterVisibility = JsonAutoDetect.Visibility.NONE)
    @JsonDeserialize(using = AppUserDeserializer.class)
    abstract static class AppUserMixin {
    }

    static class AppUserDeserializer extends JsonDeserializer<AppUser> {

        @Override
        public AppUser deserialize(JsonParser parser, DeserializationContext context) throws IOException {
            var mapper = (ObjectMapper) parser.getCodec();
            JsonNode node = mapper.readTree(parser);
            Set<SimpleGrantedAuthority> authorities = mapper.convertValue(node.get("authorities"),
                    new TypeReference<Set<SimpleGrantedAuthority>>() {
                    });
            // La contraseña se borra tras el login y no se restaura
            return new AppUser(node.get("username").asText(), "", node.get("enabled").asBoolean(), authorities,
                    node.hasNonNull("clientId") ? node.get("clientId").asText() : null);
        }
    }

    @JsonTypeInfo(use = JsonTypeInfo.Id.CLASS)
    abstract static class DetailsMixin {
    }
}
