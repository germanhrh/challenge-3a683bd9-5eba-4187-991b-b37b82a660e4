package com.bancoseguro.core.domain.model;

import java.util.Objects;


public record UserCredentials(
    String username,
    String passwordHash,
    Role role,
    boolean accountLocked,
    boolean credentialsExpired) {

    public UserCredentials {
        Objects.requireNonNull(username, "Username cannot be null");
        Objects.requireNonNull(passwordHash, "Password cannot be null");
        Objects.requireNonNull(role, "Role cannot be null");
        if (username.isBlank() || passwordHash.isBlank() ) {
            throw new IllegalArgumentException("Username and passwordHash cannot be blank");
        }
    }

    public boolean isAdmin() {
        return role == Role.ADMIN;
    }

    public boolean isActive() {
        return !accountLocked && !credentialsExpired;
    }

    @Override
    public String toString() {
        return String.format("UserCredentials[username=%s, role=%s]", username, role);
    }

    public UserCredentials lockAccount() {
        return new UserCredentials(username, passwordHash, role, true, credentialsExpired);
    }

    public UserCredentials expireCredentials() {
        return new UserCredentials(username, passwordHash, role, accountLocked, true);
    }
}