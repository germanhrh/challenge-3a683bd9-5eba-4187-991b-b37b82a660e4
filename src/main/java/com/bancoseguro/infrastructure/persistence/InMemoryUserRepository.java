package com.bancoseguro.infrastructure.persistence;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import com.bancoseguro.core.domain.model.UserCredentials;
import com.bancoseguro.core.domain.port.UserRepository;
import org.springframework.stereotype.Repository;

@Repository
public class InMemoryUserRepository implements UserRepository {

    private final Map<String, UserCredentials> users = new ConcurrentHashMap<>();

    @Override
    public Optional<UserCredentials> findByUsername(String username) {
        if (username == null) {
            return Optional.empty();
        }
        return Optional.ofNullable(users.get(username));
    }

    @Override
    public boolean existsByUsername(String username) {
        if (username == null) {
            return false;
        }
        return users.containsKey(username);
    }

    @Override
    public UserCredentials save(UserCredentials user) {
        users.put(user.username(), user);
        return user;
    }
}
