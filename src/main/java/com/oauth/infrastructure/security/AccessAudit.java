package com.oauth.infrastructure.security;

import org.springframework.stereotype.Component;
import org.springframework.web.context.request.RequestContextHolder;
import org.springframework.web.context.request.ServletRequestAttributes;

import com.oauth.infrastructure.output.database.AccessAuditJpaEntity;
import com.oauth.infrastructure.output.database.persistence.AccessAuditRepository;

import lombok.extern.slf4j.Slf4j;

/**
 * Registra los accesos concedidos y rechazados. Si no puede guardarlos, la operación falla:
 * no debe haber accesos sin rastro.
 */
@Slf4j
@Component
public class AccessAudit {

    public enum Event {
        LOGIN_OK, LOGIN_FAILED, LOGIN_BLOCKED, ACCESS_GRANTED, ACCESS_DENIED, TOKEN_ISSUED, TOKEN_DENIED, LOGOUT
    }

    private final AccessAuditRepository repository;

    public AccessAudit(AccessAuditRepository repository) {
        this.repository = repository;
    }

    public void record(Event event, String username, String clientId, String detail) {
        var user = clean(username);
        var client = clean(clientId);
        var ip = currentIp();
        repository.save(new AccessAuditJpaEntity(event.name(), user, client, ip, detail));
        log.info("AUDIT event={} user={} client={} ip={} detail={}", event, user, client, ip, detail);
    }

    private static String currentIp() {
        return RequestContextHolder.getRequestAttributes() instanceof ServletRequestAttributes attributes
                ? ClientIp.of(attributes.getRequest())
                : null;
    }

    // Usuario y cliente los escribe quien llama: sin saltos de línea y a la medida de la columna
    private static String clean(String value) {
        if (value == null) {
            return null;
        }
        var safe = value.replaceAll("\\p{Cntrl}", "_");
        return safe.length() > 100 ? safe.substring(0, 100) : safe;
    }
}
