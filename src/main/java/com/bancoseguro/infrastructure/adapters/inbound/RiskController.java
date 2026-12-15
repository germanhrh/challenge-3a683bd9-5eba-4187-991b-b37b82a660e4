package com.bancoseguro.infrastructure.adapters.inbound;

import com.bancoseguro.core.domain.model.Risk;
import java.util.List;
import java.util.Map;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api")
public class RiskController {

    @GetMapping("/health")
    public Map<String, String> health() {
        return Map.of("status", "UP");
    }

    @GetMapping("/risks")
    public List<Map<String, String>> risks() {
        List<Risk> risks = List.of(
            new Risk("R-001", "Dependencias con vulnerabilidades conocidas",
                Risk.RiskLevel.CRITICAL, "Actualizar dependencias", "pom.xml"),
            new Risk("R-002", "Acceso no autorizado a cuentas",
                Risk.RiskLevel.HIGH, "Autenticacion y autorizacion", "API"));
        return risks.stream()
            .map(risk -> Map.of(
                "id", risk.id(),
                "description", risk.description(),
                "level", risk.level().name(),
                "component", risk.affectedComponent()))
            .toList();
    }
}
