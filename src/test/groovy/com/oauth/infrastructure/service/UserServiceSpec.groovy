package com.oauth.infrastructure.service

import com.oauth.domain.UserDomain
import com.oauth.application.out.persistence.UserRepositoryPort
import com.oauth.application.service.UserService
import spock.lang.Specification
import java.time.Instant

class UserServiceSpec extends Specification {

    UserRepositoryPort userRepositoryPort
    UserService userEntityService

    def setup() {
        userRepositoryPort = Mock(UserRepositoryPort)
        userEntityService = new UserService(userRepositoryPort)
    }

    def "findByUsername returns user when user exists"() {
        given:
        String username = "admin"
        UserDomain user = new UserDomain(1L, username, "hashedPassword", "admin@oauth.net", "Admin User", Set.of("ROLE_ADMIN"), true, true, true, true, Instant.now().toString(), Instant.now().toString(), null)

        when:
        Optional<UserDomain> result = userEntityService.findByUsername(username, null)

        then:
        1 * userRepositoryPort.findByUsername(username, null) >> Optional.of(user)
        result.isPresent()
        result.get().username() == username
    }

    def "findByUsername returns empty when user does not exist"() {
        given:
        String username = "nonexistent"

        when:
        Optional<UserDomain> result = userEntityService.findByUsername(username, null)

        then:
        1 * userRepositoryPort.findByUsername(username, null) >> Optional.empty()
        !result.isPresent()
    }

}
