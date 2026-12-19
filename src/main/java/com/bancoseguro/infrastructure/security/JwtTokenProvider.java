package com.bancoseguro.infrastructure.security;

import com.bancoseguro.core.domain.model.AuthenticatedUser;
import com.bancoseguro.core.domain.model.Role;
import com.bancoseguro.core.domain.model.UserCredentials;
import com.bancoseguro.core.domain.port.TokenProvider;
import io.jsonwebtoken.Claims;
import io.jsonwebtoken.JwtException;
import io.jsonwebtoken.Jwts;
import io.jsonwebtoken.security.Keys;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.time.temporal.ChronoUnit;
import java.util.Date;
import java.util.Optional;
import javax.crypto.SecretKey;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

@Component
public class JwtTokenProvider implements TokenProvider {

    private static final Logger logger = LoggerFactory.getLogger(JwtTokenProvider.class);

    private final SecretKey key;
    private final long expirationMinutes;

    public JwtTokenProvider(
            @Value("${app.jwt.secret:}") String secret,
            @Value("${app.jwt.expiration-minutes:15}") long expirationMinutes) {
        if (secret == null || secret.getBytes(StandardCharsets.UTF_8).length < 32) {
            throw new IllegalStateException(
                    "La propiedad app.jwt.secret (APP_JWT_SECRET) debe tener al menos 32 bytes (256 bits) para HS256.");
        }
        this.key = Keys.hmacShaKeyFor(secret.getBytes(StandardCharsets.UTF_8));
        this.expirationMinutes = expirationMinutes;
    }

    @Override
    @SuppressWarnings("java:S2143") // La API de JJWT exige java.util.Date en issuedAt() y expiration(), sin sobrecargas para java.time.Instant
    public String generate(UserCredentials user) {
        Instant ahora = Instant.now();

        return Jwts.builder()
                .subject(user.username())
                .claim("role", user.role().name())
                .issuedAt(Date.from(ahora))
                .expiration(Date.from(ahora.plus(expirationMinutes, ChronoUnit.MINUTES)))
                .signWith(key)
                .compact();
    }

    @Override
    public Optional<AuthenticatedUser> validate(String token) {
        if (token == null || token.isBlank()) {
            return Optional.empty();
        }

        try {
            Claims claims = Jwts.parser()
                    .verifyWith(key)
                    .build()
                    .parseSignedClaims(token)
                    .getPayload();

            String username = claims.getSubject();
            String roleName = claims.get("role", String.class);

            if (username == null || roleName == null) {
                return Optional.empty();
            }

            Role role = Role.valueOf(roleName);
            return Optional.of(new AuthenticatedUser(username, role));
        } catch (JwtException | IllegalArgumentException e) {
            logger.debug("Token JWT inválido o expirado: {}", e.getMessage());
            return Optional.empty();
        }
    }
}