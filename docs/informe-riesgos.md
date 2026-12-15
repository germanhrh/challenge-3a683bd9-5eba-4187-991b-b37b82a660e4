# Informe de evaluación de riesgos: BancoSeguro (Fase 1)

**Fecha:** 14 de diciembre de 2026
**Alcance:** aplicación BancoSeguro (Spring Boot 3.4.13, Java 21) ejecutada en `http://localhost:8081`, y su modelo de dominio.
**Herramienta:** OWASP ZAP 2.17.1.
**Evidencia:** [`evidencias/zap-report-bancoseguro.html`](evidencias/zap-report-bancoseguro.html)
**Estado del documento:** BORRADOR. Las puntuaciones de probabilidad e impacto son una propuesta pendiente de revisión por el autor.

## 1. Metodología

1. **Identificación** con dos fuentes:
   - OWASP ZAP: escaneo dinámico (spider y escaneo activo) de la aplicación en ejecución.
   - Revisión del diseño y del modelo de dominio (`UserCredentials.java`, `Risk.java`) para riesgos que un escáner dinámico no puede ver sin endpoints autenticados.
2. **Valoración.** Cada riesgo recibe una **probabilidad** (1 a 5) y un **impacto** (1 a 5).
   `Prioridad = Probabilidad × Impacto`.
3. **Clasificación por prioridad:**

| Prioridad | Nivel |
|---|---|
| 15 a 25 | Crítico |
| 10 a 14 | Alto |
| 5 a 9 | Medio |
| 1 a 4 | Bajo |

**Escala de probabilidad:** 1 muy improbable, 2 improbable, 3 posible, 4 probable, 5 casi seguro.
**Escala de impacto:** 1 insignificante, 2 menor, 3 moderado, 4 mayor (afecta datos de clientes o continuidad), 5 severo (pérdida de dinero, datos personales o confianza).

Este enfoque sigue la lógica de matrices de riesgo usadas en la guía OWASP Risk Rating y en marcos como ISO/IEC 27005 y NIST SP 800-30.

## 2. Resultados de OWASP ZAP

Objetivo: `http://localhost:8081`. Se registraron 6 URLs (`/`, `/api/health`, `/api/risks`, `/api/users`, `/api/login`, `/robots.txt`) y se ejecutó un escaneo activo.

| Alerta | Riesgo ZAP | Instancias | Evidencia |
|---|---|---|---|
| Método de autenticación débil | Medio | 6 | Cabecera `WWW-Authenticate: Basic realm="Realm"` sobre HTTP |
| Cookie sin el atributo SameSite | Bajo | 5 | Cookie `JSESSIONID` |
| Respuesta de gestión de sesión identificada | Informativo | 6 | Uso de sesión por cookie |

Datos adicionales del reporte: 100 % de las respuestas fueron 4xx y se identificaron 6 endpoints, todos GET.

## 3. Hallazgos de la revisión de diseño

- `UserCredentials` guarda el campo `password` tal cual, sin hash.
- `UserCredentials` incluye un campo `role`, pero ningún mecanismo lo aplica sobre endpoints.
- `Risk` ya usa `PreparedStatement` con `setString` en sus consultas.

## 4. Registro de riesgos

| ID | Riesgo | Fuente | Prob. | Impacto | Prioridad | Nivel |
|---|---|---|---|---|---|---|
| R1 | Autenticación Basic sobre HTTP sin cifrar | ZAP | 4 | 4 | 16 | Crítico |
| R2 | Contraseñas sin hashing seguro | Diseño | 3 | 5 | 15 | Crítico |
| R3 | Ausencia de autorización por roles (RBAC) | Diseño | 3 | 4 | 12 | Alto |
| R4 | Inyección SQL en consultas futuras | Diseño | 2 | 5 | 10 | Alto |
| R5 | Sesión por cookie `JSESSIONID` expuesta (robo de sesión) | ZAP | 3 | 3 | 9 | Medio |
| R6 | Cookie de sesión sin atributo SameSite (riesgo CSRF) | ZAP | 2 | 3 | 6 | Medio |

### R1. Autenticación Basic sobre HTTP
- **Descripción:** ZAP detectó Basic sobre una conexión sin cifrar. Usuario y contraseña viajan en Base64, que es reversible (CWE-319).
- **Impacto:** robo de credenciales de clientes por interceptación en la red.
- **Mitigación (prioridad 1):** habilitar HTTPS/TLS y redirigir todo el tráfico HTTP. Reemplazar Basic por autenticación con tokens JWT firmados y con expiración.

### R2. Contraseñas sin hashing seguro
- **Descripción:** `UserCredentials` mantiene la contraseña en texto plano en memoria. Valida complejidad, pero no la protege con un algoritmo de hash.
- **Impacto:** si se persiste o se registra, un acceso a los datos expone todas las contraseñas.
- **Mitigación (prioridad 2):** guardar solo el hash con bcrypt (por ejemplo `BCryptPasswordEncoder`), nunca registrar la contraseña y validar con `matches`.

### R3. Ausencia de autorización por roles
- **Descripción:** existe el campo `role` en el modelo, pero ningún mecanismo lo aplica. Hoy solo hay autenticación.
- **Impacto:** un usuario autenticado podría acceder a operaciones de administración.
- **Mitigación (prioridad 3):** definir roles (por ejemplo `CLIENTE`, `ADMIN`) y restringir endpoints con `@PreAuthorize` o reglas en `SecurityFilterChain`. Probar los casos con rol insuficiente.

### R4. Inyección SQL
- **Descripción:** hoy las consultas de `Risk` usan `PreparedStatement`, lo cual es correcto. El riesgo es que nuevo código construya SQL por concatenación.
- **Impacto:** lectura o modificación no autorizada de datos bancarios.
- **Mitigación (prioridad 4):** exigir consultas parametrizadas (`PreparedStatement`, `setParameter`), prohibir concatenar SQL y validar entradas. Incluir pruebas de inyección en el plan de pruebas.

### R5. Sesión por cookie expuesta
- **Descripción:** ZAP identificó gestión de sesión con `JSESSIONID`. Sobre HTTP, la cookie puede ser interceptada y reutilizada para suplantar al usuario.
- **Impacto:** acceso a la cuenta de otro cliente sin conocer su contraseña.
- **Mitigación (prioridad 5):** marcar la cookie como `Secure` y `HttpOnly`, usar HTTPS, expirar sesiones por inactividad o reemplazar la sesión por tokens con expiración corta.

### R6. Cookie sin SameSite
- **Descripción:** `JSESSIONID` se emite sin `SameSite`, lo que facilita ataques CSRF (CWE-1275).
- **Impacto:** acciones no deseadas ejecutadas con la sesión del usuario.
- **Mitigación (prioridad 6):** configurar `SameSite=Strict` (o `Lax`) para la cookie. Con autenticación por token en cabecera, sin cookie de sesión, el riesgo desaparece.

## 5. Plan de mitigación priorizado

| Orden | Acción | Riesgos |
|---|---|---|
| 1 | Habilitar HTTPS y sustituir Basic por tokens | R1, R5 |
| 2 | Hash de contraseñas con bcrypt | R2 |
| 3 | Implementar autorización por roles | R3 |
| 4 | Consultas parametrizadas y pruebas de inyección | R4 |
| 5 | Atributos de cookie `SameSite`, `Secure` y `HttpOnly` | R5, R6 |

## 6. Limitaciones

- La aplicación responde `401` en todas las rutas. El escaneo de ZAP cubrió solo 6 URLs, todas con respuesta 4xx, así que no se probaron inyecciones ni lógica de negocio autenticada.
- Se escaneó el entorno local, no uno productivo.
- R2, R3 y R4 provienen del análisis de diseño y no de ZAP, porque el escáner no puede observarlos sin endpoints autenticados.
- Las puntuaciones de probabilidad e impacto son estimaciones y deben revisarse con el equipo.
- Para exponer la aplicación se añadió un andamiaje mínimo (clase principal y endpoints de prueba). La lógica de seguridad no está implementada.

## 7. Próximos pasos

1. Revisar y ajustar las puntuaciones.
2. Repetir el escaneo de ZAP cuando existan endpoints autenticados.
