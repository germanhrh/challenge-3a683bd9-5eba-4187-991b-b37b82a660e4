package com.bancoseguro.infrastructure.adapters.inbound;

import com.bancoseguro.core.domain.model.UserCredentials;
import com.bancoseguro.core.domain.port.TokenProvider;
import com.bancoseguro.core.domain.service.UserService;
import com.bancoseguro.infrastructure.adapters.inbound.dto.LoginRequest;
import com.bancoseguro.infrastructure.adapters.inbound.dto.LoginResponse;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.Optional;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final UserService userService;
    private final TokenProvider tokenProvider;

    public AuthController(UserService userService, TokenProvider tokenProvider) {
        this.userService = userService;
        this.tokenProvider = tokenProvider;
    }

    @PostMapping("/login")
    public ResponseEntity<Object> login(@RequestBody(required = false) LoginRequest request) {
        if (request == null
                || request.username() == null || request.username().isBlank()
                || request.password() == null || request.password().isBlank()) {
            return ResponseEntity
                    .badRequest()
                    .body(Map.of("error", "El usuario y la contraseña no pueden estar vacíos"));
        }

        Optional<UserCredentials> userOptional = userService.authenticate(request.username(), request.password());

        if (userOptional.isEmpty()) {
            return ResponseEntity
                    .status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Credenciales inválidas"));
        }

        String token = tokenProvider.generate(userOptional.get());

        return ResponseEntity.ok(new LoginResponse(token, "Bearer"));
    }
}
