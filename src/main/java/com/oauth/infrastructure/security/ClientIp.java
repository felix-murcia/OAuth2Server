package com.oauth.infrastructure.security;

import jakarta.servlet.http.HttpServletRequest;

/**
 * IP de origen de una petición. CF-Connecting-IP la fija Cloudflare; X-Forwarded-For
 * conserva lo que envíe el propio cliente y no sirve para identificarlo.
 */
public final class ClientIp {

    private ClientIp() {
    }

    public static String of(HttpServletRequest request) {
        var cloudflare = request.getHeader("CF-Connecting-IP");
        return cloudflare != null && cloudflare.matches("[0-9A-Fa-f:.]{3,45}") ? cloudflare : request.getRemoteAddr();
    }
}
