package com.bancoseguro.infrastructure.adapters.inbound.dto;

public record LoginResponse(String token, String tokenType) {

    // Constructor compacto para forzar que tokenType sea siempre "Bearer"
    public LoginResponse {
        tokenType = "Bearer";
    }

    // Constructor sobrecargado para instanciar pasando únicamente el token
    public LoginResponse(String token) {
        this(token, "Bearer");
    }
}
