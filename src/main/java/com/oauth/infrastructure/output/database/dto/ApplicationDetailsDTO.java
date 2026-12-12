package com.oauth.infrastructure.output.database.dto;

/**
 * Value object para detalles de autenticación específicos de aplicación
 * Record inmutable para clientId e IP de origen
 */
public record ApplicationDetailsDTO(String clientId, String remoteAddress) {

    @Override
    public String toString() {
        return String.format("ApplicationDetails{clientId='%s'}", clientId());
    }
}
