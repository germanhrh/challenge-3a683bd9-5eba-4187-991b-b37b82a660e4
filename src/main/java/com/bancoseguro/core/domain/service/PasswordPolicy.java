package com.bancoseguro.core.domain.service;

import java.util.regex.Pattern;

public class PasswordPolicy {
    private static final Pattern PASSWORD_PATTERN = Pattern.compile(
            "^(?=.*[0-9])(?=.*[a-z])(?=.*[A-Z])(?=.*[@#$%^&+=])(?=\\S+$).{8,}$"
    );

    private PasswordPolicy() {
        // Evita que se instancie la clase utilitaria
    }

    public static void validate(String rawPassword) {
        if (rawPassword == null || !PASSWORD_PATTERN.matcher(rawPassword).matches()) {
            throw new IllegalArgumentException("Password does not meet security requirements");
        }
    }
}
