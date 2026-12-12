package com.oauth.infrastructure.output.database;

import java.time.Instant;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Table;
import lombok.AccessLevel;
import lombok.Getter;
import lombok.NoArgsConstructor;

/** Una entrada del registro de auditoría. Solo se insertan, nunca se modifican. */
@Entity
@Table(name = "access_audit")
@Getter
@NoArgsConstructor(access = AccessLevel.PROTECTED)
public class AccessAuditJpaEntity {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "occurred_at", nullable = false, updatable = false)
    private Instant occurredAt;

    @Column(nullable = false, updatable = false, length = 30)
    private String event;

    @Column(updatable = false, length = 100)
    private String username;

    @Column(name = "client_id", updatable = false, length = 100)
    private String clientId;

    @Column(updatable = false, length = 45)
    private String ip;

    @Column(updatable = false, length = 100)
    private String detail;

    public AccessAuditJpaEntity(String event, String username, String clientId, String ip, String detail) {
        this.occurredAt = Instant.now();
        this.event = event;
        this.username = username;
        this.clientId = clientId;
        this.ip = ip;
        this.detail = detail;
    }
}
