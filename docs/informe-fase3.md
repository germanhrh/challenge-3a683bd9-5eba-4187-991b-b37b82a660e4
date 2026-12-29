# Implementación de técnicas de seguridad: BancoSeguro (Fase 3)

**Fecha:** 28 de diciembre de 2026
**Stack:** Java 21, Spring Boot 3.5.15, Spring Security, JJWT 0.13.0, Cucumber 8.1.0

## 1. Resumen

Se implementaron cuatro técnicas de seguridad sobre BancoSeguro, siguiendo la arquitectura hexagonal del proyecto (contratos en `core/domain/port`, implementaciones en `infrastructure`):

| Técnica | Qué se logró | Riesgo de la Fase 1 que cubre |
|---|---|---|
| Contraseñas con bcrypt | Solo se almacena el hash, nunca la contraseña | R2 |
| Autenticación JWT | Tokens firmados y con expiración, sin sesión ni cookies | R1 (parcial), R5, R6 |
| Autorización RBAC | Acceso por rol, con respuestas 401 y 403 diferenciadas | R3 |
| Consultas parametrizadas | `PreparedStatement` con parámetros, verificado con una prueba de inyección | R4 |

Las pruebas de aceptación (15 escenarios) pasan, y el comando de verificación del reto termina sin errores.

## 2. Contraseñas con bcrypt

**Qué se hizo**
- `PasswordHasher` (contrato en `core/domain/port`) y `BcryptPasswordHasher` (implementación en `infrastructure/security`), basada en `BCryptPasswordEncoder`.
- `UserCredentials` guarda `passwordHash` en lugar de la contraseña. Se eliminó `getMaskedPassword()` y se redefinió `toString()` para que el hash no aparezca en los logs.
- `PasswordPolicy` (en `core/domain/service`) valida la complejidad de la contraseña **antes** de calcular el hash: mínimo 8 caracteres, con mayúscula, minúscula, número y un símbolo de `@#$%^&+=`, sin espacios.
- `UserService.register` valida la política, comprueba que el usuario no exista, calcula el hash y guarda.

**Decisiones**
- Costo de bcrypt: 10 (el valor por defecto de Spring Security).
- `matches` devuelve `false` si recibe un valor nulo, para que un login con datos vacíos se rechace sin lanzar errores.
- La validación de complejidad se separó del modelo, porque no tiene sentido aplicarla a un hash.

**Limitación:** bcrypt solo considera los primeros 72 bytes de la contraseña.

## 3. Autenticación con JWT

**Qué se hizo**
- `TokenProvider` (contrato) y `JwtTokenProvider` (implementación con JJWT).
- El token contiene el usuario (`subject`), el rol (`role`), la fecha de emisión y la de expiración, y se firma con la clave secreta.
- La validación acepta únicamente tokens firmados con la clave del sistema y no caducados. Un token sin firma (`alg: none`), con otra clave, caducado, alterado o mal formado se rechaza y devuelve vacío.
- `POST /api/auth/login` recibe usuario y contraseña. Si son correctos devuelve el token (`Bearer`). Si no, responde 401 con el mismo mensaje (`Credenciales inválidas`) tanto para una contraseña errónea como para un usuario inexistente, de modo que no se puede averiguar qué usuarios existen. Campos vacíos devuelven 400.

**Decisiones**
- Expiración de 15 minutos por defecto (`app.jwt.expiration-minutes`). Un tiempo corto limita el daño de un token robado.
- El secreto llega por la variable de entorno `APP_JWT_SECRET` y debe tener al menos 32 bytes. Si falta o es corto, **la aplicación no arranca**.
- La API es *stateless*: sin sesiones ni cookies.

**Aviso de SonarLint (java:S2143):** JJWT 0.13.0 solo acepta `java.util.Date` en `issuedAt` y `expiration`. Las fechas se calculan con `java.time` y se convierten a `Date` en el último momento, por lo que el aviso es una limitación de la librería.

## 4. Autorización con RBAC

**Qué se hizo**
- Roles definidos en el enum `Role`: `CLIENTE` y `ADMIN`.
- `JwtAuthenticationFilter` lee la cabecera `Authorization: Bearer <token>`, valida el token y registra el usuario con la autoridad `ROLE_<rol>`.
- `SecurityConfig` define las reglas, en este orden:

| Ruta | Acceso |
|---|---|
| `POST /api/auth/login` | Público |
| `/error` | Público (para que los errores de petición no se conviertan en 403) |
| `/api/risks` | Solo `ADMIN` |
| Cualquier otra ruta (por ejemplo `/api/health`) | Cualquier usuario autenticado |

- `RestAuthenticationEntryPoint` responde **401** (`No autenticado`) cuando falta la identidad o el token es inválido. `RestAccessDeniedHandler` responde **403** (`Acceso denegado`) cuando el usuario está identificado pero su rol no alcanza.

**Decisión: CSRF desactivado (java:S4502).** La API no usa sesión ni cookies, y el token viaja en la cabecera `Authorization`, que el navegador no envía por su cuenta. Por eso no hay credencial que un sitio externo pueda reutilizar. Se documentó con `@SuppressWarnings("java:S4502")` y un comentario en `SecurityConfig`. Si algún día se añade una cookie de sesión, hay que reactivarlo.

**Usuarios iniciales:** `UserSeeder` crea `admin` y `cliente` al arrancar, con contraseñas tomadas de `APP_SEED_ADMIN_PASSWORD` y `APP_SEED_CLIENTE_PASSWORD`. No hay contraseñas escritas en el código. Si una contraseña no cumple la política, la aplicación no arranca.

## 5. Prevención de inyección SQL

**Qué se hizo**
- Se revisó el código fuente. El único acceso a base de datos es `Risk.findByComponent` y `Risk.findByLevel`, y ambos usan `PreparedStatement` con parámetros (`?` y `setString`). No hay SQL armado por concatenación en ningún archivo.
- Se añadió una prueba de aceptación que usa H2 en memoria y envía `' OR '1'='1` como filtro. La consulta devuelve cero resultados, y un filtro legítimo devuelve solo los riesgos del componente pedido.

**Decisión asumida:** la revisión automática del reto prohíbe el texto `${`. Ese texto aparece en `UserSeeder` y `JwtTokenProvider` como marcador de configuración de Spring (`@Value("${app.jwt.secret:}")`), no como SQL. Se decidió no reescribir esas clases y documentarlo aquí.

## 6. Pruebas de aceptación

Se escribieron 15 escenarios en Gherkin (Cucumber), con pasos en `SecuritySteps`. Cada escenario arranca la aplicación en un puerto libre con secretos y contraseñas generados al vuelo, por lo que no quedan secretos en el repositorio.

| Archivo | Escenarios | Qué comprueban |
|---|---|---|
| `autenticacion.feature` | 6 | Login correcto, contraseña incorrecta, usuario inexistente, campos vacíos, hash almacenado (empieza con `$2`), contraseña débil rechazada |
| `autorizacion.feature` | 7 | Sin token, token basura, rol alterado, token caducado, token de otra clave (todos 401), rol insuficiente (403) y acceso de `admin` (200) |
| `inyeccion-sql.feature` | 2 | Filtro con `' OR '1'='1` y filtro legítimo |

**Resultado:** `mvn -B test` ejecuta 15 de 15 sin fallos.

**Las pruebas detectan fallos reales.** Se rompió el código a propósito y se comprobó que las pruebas fallan:
- Con `/api/risks` abierto a todos, fallaron 6 pruebas de autorización.
- Con el SQL concatenado en `findByComponent`, falló la prueba de inyección.

**Ajuste técnico:** el motor de Cucumber 8.1.0 requiere JUnit Platform 1.14 o superior, y Spring Boot 3.5 trae la 1.12. Se fijó `junit-jupiter.version` en 5.14.2 en el `pom.xml`, sin cambiar la versión de Cucumber.

## 7. Riesgos de la Fase 1 y su estado

| Riesgo | Estado | Cómo |
|---|---|---|
| R1. Autenticación Basic sobre HTTP | **Parcial** | Basic y la autenticación por formulario se eliminaron y se reemplazaron por JWT. **El transporte sigue siendo HTTP**: no se configuró HTTPS/TLS |
| R2. Contraseñas sin hash | Mitigado | bcrypt, con prueba |
| R3. Sin autorización por roles | Mitigado | RBAC con 401 y 403, con pruebas |
| R4. Inyección SQL futura | Mitigado en el código actual | Consultas parametrizadas y prueba de inyección. Código nuevo debe seguir el mismo patrón |
| R5. Sesión por cookie expuesta | Mitigado | No hay sesión ni cookie |
| R6. Cookie sin SameSite | No aplica | No existe cookie. Se comprobó que las respuestas no incluyen `Set-Cookie` |

## 8. Limitaciones

- **Sin HTTPS.** El token y las credenciales viajan sin cifrar en el entorno local. En un despliegue real es obligatorio configurar TLS (R1 queda parcial por esto).
- **Sin revocación de tokens.** Un token robado sirve hasta que caduca (15 minutos). Cerrar sesión no lo invalida.
- **Usuarios en memoria.** Se pierden al reiniciar. En producción irían en una base de datos, con consultas parametrizadas.
- **Posible enumeración por tiempo de respuesta.** Un usuario inexistente responde más rápido que uno existente con contraseña errónea, porque no se calcula bcrypt. Se mitigaría comparando contra un hash falso.
- **Sin límite de intentos.** No hay bloqueo ni retraso tras intentos fallidos de login, así que cabe fuerza bruta.
- **`jjwt-impl` 0.13.0** tiene una vulnerabilidad alta (amplificación de datos) sin versión corregida publicada (Fase 2).
- **bcrypt** solo usa los primeros 72 bytes de la contraseña.
- **El adaptador de escaneo no está conectado** a la aplicación: `BancoSeguroApplication` excluye el paquete `outbound`, porque `SnykClient` y `SonarLintClient` requieren valores (`apiUrl`, `apiToken`) que no están definidos.
- **Se probó en local**, no en un entorno productivo, y no se repitió el escaneo de OWASP ZAP sobre los endpoints autenticados.

## 9. Cómo ejecutar

Variables de entorno necesarias (los valores son de ejemplo, usa los tuyos):

```
APP_JWT_SECRET=<mínimo 32 bytes>
APP_SEED_ADMIN_PASSWORD=<cumple la política de contraseñas>
APP_SEED_CLIENTE_PASSWORD=<cumple la política de contraseñas>
```

- Verificación del reto: `mvn -q -B -DskipTests -Dspring-boot.repackage.skip=true package`
- Pruebas de aceptación: `mvn -B test` (reporte en `target/cucumber-reports/cucumber.html`)
- Arranque: `mvn spring-boot:run` (puerto 8081)
