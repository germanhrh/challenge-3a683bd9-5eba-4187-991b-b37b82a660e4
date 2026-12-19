package com.bancoseguro.core.domain.port;

import com.bancoseguro.core.domain.model.UserCredentials;

import java.util.Optional;

public interface UserRepository {

    Optional<UserCredentials> findByUsername(String username);
    boolean existsByUsername(String username);
    UserCredentials save(UserCredentials user);
}
