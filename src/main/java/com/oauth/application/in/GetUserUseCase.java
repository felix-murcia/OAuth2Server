package com.oauth.application.in;

import java.util.Optional;

import com.oauth.domain.UserDomain;

/**
 * Puerto de entrada para el caso de uso de obtención de usuario
 * Define la interfaz que implementa el caso de uso
 */
public interface GetUserUseCase {

    /**
     * Busca un usuario por su nombre dentro de una aplicación (null: administración)
     */
    Optional<UserDomain> findByUsername(String username, String clientId);

    /**
     * Busca un usuario por su ID
     */
    Optional<UserDomain> findById(Long id);

    UserDomain save(UserDomain user);

    void deleteById(Long id);

    void delete(UserDomain user);
}
