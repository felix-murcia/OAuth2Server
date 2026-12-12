package com.oauth.infrastructure.output.database.persistence;

import java.util.List;

import org.springframework.data.jpa.repository.JpaRepository;

import com.oauth.infrastructure.output.database.AccessAuditJpaEntity;

public interface AccessAuditRepository extends JpaRepository<AccessAuditJpaEntity, Long> {

    List<AccessAuditJpaEntity> findByUsernameOrderById(String username);
}
