package com.oauth.application.service;

import com.oauth.application.in.CreateUserUseCase;
import com.oauth.application.out.persistence.CreateUserRepositoryPort;
import com.oauth.application.out.security.PasswordEncoderPort;
import com.oauth.domain.UserDomain;

@org.springframework.stereotype.Service
public class CreateUserService implements CreateUserUseCase {

    private final CreateUserRepositoryPort createUserRepositoryPort;

    private final PasswordEncoderPort passwordEncoder;

    public CreateUserService(CreateUserRepositoryPort createUserRepositoryPort, PasswordEncoderPort passwordEncoder) {
        this.createUserRepositoryPort = createUserRepositoryPort;
        this.passwordEncoder = passwordEncoder;
    }

    @Override
    public UserDomain execute(UserDomain user) {
        return createUserRepositoryPort.save(new UserDomain(user.id(), user.username(),
                passwordEncoder.encode(user.password()), user.email(), user.fullName(), user.roles(), user.enabled(),
                user.accountNonExpired(), user.accountNonLocked(), user.credentialsNonExpired(), user.createdAt(),
                user.updatedAt(), user.clientId()));
    }
}