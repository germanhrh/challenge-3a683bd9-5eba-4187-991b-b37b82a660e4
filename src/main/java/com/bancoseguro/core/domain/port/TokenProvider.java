package com.bancoseguro.core.domain.port;

import com.bancoseguro.core.domain.model.AuthenticatedUser;
import com.bancoseguro.core.domain.model.UserCredentials;

import java.util.Optional;

public interface TokenProvider {
    String generate(UserCredentials user);
    Optional<AuthenticatedUser> validate(String token);
}
