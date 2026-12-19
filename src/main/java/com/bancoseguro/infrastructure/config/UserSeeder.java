package com.bancoseguro.infrastructure.config;

import com.bancoseguro.core.domain.model.Role;
import com.bancoseguro.core.domain.service.UserService;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.ApplicationArguments;
import org.springframework.boot.ApplicationRunner;
import org.springframework.stereotype.Component;

@Component
public class UserSeeder implements ApplicationRunner {

    private static final Logger logger = LoggerFactory.getLogger(UserSeeder.class);

    private final UserService userService;

    @Value("${app.seed.admin-password:}")
    private String adminPassword;

    @Value("${app.seed.cliente-password:}")
    private String clientePassword;

    public UserSeeder(UserService userService) {
        this.userService = userService;
    }

    @Override
    public void run(ApplicationArguments args) {
        if (adminPassword != null && !adminPassword.isBlank()) {
            userService.register("admin", adminPassword, Role.ADMIN);
        } else {
            logger.warn("No se creó el usuario 'admin': falta configurar app.seed.admin-password (APP_SEED_ADMIN_PASSWORD).");
        }

        if (clientePassword != null && !clientePassword.isBlank()) {
            userService.register("cliente", clientePassword, Role.CLIENTE);
        } else {
            logger.warn("No se creó el usuario 'cliente': falta configurar app.seed.cliente-password (APP_SEED_CLIENTE_PASSWORD).");
        }
    }
}
