package com.oauth.infrastructure.output.database.adapter;

import java.time.Instant;
import java.util.Optional;
import java.util.Set;

import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Repository;
import org.springframework.web.server.ResponseStatusException;

import com.oauth.application.out.persistence.CreateUserRepositoryPort;
import com.oauth.application.out.persistence.UserRepositoryPort;
import com.oauth.domain.UserDomain;
import com.oauth.infrastructure.output.database.RoleJpaEntity;
import com.oauth.infrastructure.output.database.UserJpaEntity;
import com.oauth.infrastructure.output.database.persistence.ApplicationRepository;
import com.oauth.infrastructure.output.database.persistence.RoleRepository;
import com.oauth.infrastructure.output.database.persistence.UserEntityRepository;

@Repository
public class UserRepositoryAdapter implements UserRepositoryPort, CreateUserRepositoryPort {

    private final UserEntityRepository userRepository;
    private final RoleRepository roleRepository;

    private final ApplicationRepository applicationRepository;

    public UserRepositoryAdapter(UserEntityRepository userRepository, RoleRepository roleRepository,
            ApplicationRepository applicationRepository) {
        this.applicationRepository = applicationRepository;
        this.userRepository = userRepository;
        this.roleRepository = roleRepository;
    }

    @Override
    public Optional<UserDomain> findById(Long id) {
        return userRepository.findById(id).map(this::toDomain);
    }

    @Override
    public Optional<UserDomain> findByUsername(String username, String clientId) {
        var user = clientId == null
                ? userRepository.findByUsernameAndApplicationIsNull(username)
                : userRepository.findByUsernameAndApplicationClientId(username, clientId);
        return user.map(this::toDomain);
    }

    @Override
    public UserDomain save(UserDomain user) {
        UserJpaEntity entity = toEntity(user);
        if (user.clientId() != null) {
            entity.setApplication(applicationRepository.findByClientId(user.clientId())
                    .orElseThrow(() -> new ResponseStatusException(HttpStatus.BAD_REQUEST, "La aplicación no existe")));
        }
        return toDomain(userRepository.save(entity));
    }

    @Override
    public void deleteById(Long id) {
        userRepository.deleteById(id);
    }

    @Override
    public void delete(UserDomain user) {
        if (user.id() != null) {
            userRepository.deleteById(user.id());
        }
    }

    private UserDomain toDomain(UserJpaEntity entity) {
        Set<String> rolesStr = entity.getRoles().stream()
                .map(RoleJpaEntity::getName)
                .collect(java.util.stream.Collectors.toSet());
        if (rolesStr.isEmpty())
            rolesStr = Set.of("ROLE_USER");

        return new UserDomain(
                entity.getId(),
                entity.getUsername(),
                entity.getPassword(),
                entity.getEmail(),
                entity.getFullName() != null ? entity.getFullName() : "",
                rolesStr,
                entity.getEnabled() != null ? entity.getEnabled() : true,
                true,
                true,
                true,
                entity.getCreatedAt() != null ? entity.getCreatedAt().toString() : Instant.now().toString(),
                Instant.now().toString(),
                entity.getApplication() != null ? entity.getApplication().getClientId() : null);
    }

    private UserJpaEntity toEntity(UserDomain domain) {
        UserJpaEntity entity = new UserJpaEntity();
        if (domain.id() != null) {
            entity.setId(domain.id());
        }
        entity.setUsername(domain.username());
        entity.setPassword(domain.password());
        entity.setEmail(domain.email());
        entity.setFullName(domain.fullName());
        entity.setEnabled(domain.enabled());

        Set<RoleJpaEntity> roleEntities = domain.roles().stream()
                .map(roleName -> roleRepository.findByName(roleName)
                        .orElseGet(() -> {
                            RoleJpaEntity r = new RoleJpaEntity();
                            r.setName(roleName);
                            r.setDescription(roleName);
                            return roleRepository.save(r);
                        }))
                .collect(java.util.stream.Collectors.toSet());
        entity.setRoles(roleEntities);

        return entity;
    }
}
