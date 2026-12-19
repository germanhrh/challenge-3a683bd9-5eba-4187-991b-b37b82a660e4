package com.bancoseguro.core.domain.service;

import java.util.Optional;

import com.bancoseguro.core.domain.model.Role;
import com.bancoseguro.core.domain.model.UserCredentials;
import com.bancoseguro.core.domain.port.PasswordHasher;
import com.bancoseguro.core.domain.port.UserRepository;
import org.springframework.stereotype.Service;

@Service
public class UserService {

    private final UserRepository userRepository;
    private final PasswordHasher passwordHasher;

    public UserService(UserRepository userRepository, PasswordHasher passwordHasher) {
        this.userRepository = userRepository;
        this.passwordHasher = passwordHasher;
    }

    public UserCredentials register(String username, String rawPassword, Role role) {
        PasswordPolicy.validate(rawPassword);

        if (userRepository.existsByUsername(username)) {
            throw new IllegalArgumentException("El usuario ya existe");
        }

        String hash = passwordHasher.hash(rawPassword);
        UserCredentials user = new UserCredentials(username, hash, role, false, false);
        return userRepository.save(user);
    }

    public Optional<UserCredentials> authenticate(String username, String rawPassword) {
        return userRepository.findByUsername(username)
                .filter(UserCredentials::isActive)
                .filter(user -> passwordHasher.matches(rawPassword, user.passwordHash()));
    }
}