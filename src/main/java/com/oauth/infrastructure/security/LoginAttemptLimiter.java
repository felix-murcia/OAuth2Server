package com.oauth.infrastructure.security;

import java.time.Duration;
import java.time.Instant;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;

import org.springframework.stereotype.Component;

/** Bloquea temporalmente un par usuario e IP tras varios fallos seguidos. El estado vive en memoria. */
@Component
public class LoginAttemptLimiter {

    private static final int MAX_FAILURES = 5;
    private static final Duration WINDOW = Duration.ofMinutes(15);

    private record Attempts(int failures, Instant expiresAt) {
    }

    private final Map<String, Attempts> attempts = new ConcurrentHashMap<>();

    public boolean isBlocked(String key) {
        var current = attempts.get(key);
        return current != null && current.failures() >= MAX_FAILURES && current.expiresAt().isAfter(Instant.now());
    }

    public void failed(String key) {
        var now = Instant.now();
        attempts.values().removeIf(entry -> entry.expiresAt().isBefore(now));
        attempts.merge(key, new Attempts(1, now.plus(WINDOW)),
                (old, fresh) -> new Attempts(old.failures() + 1, fresh.expiresAt()));
    }

    public void succeeded(String key) {
        attempts.remove(key);
    }
}
