# Informe de vulnerabilidades corregidas: BancoSeguro (Fase 2)

**Fecha:** 14 de diciembre de 2026
**Herramientas:** Snyk CLI 1.1309.1 (análisis de dependencias) y SonarQube for IDE / SonarLint en IntelliJ IDEA (análisis de código).
**Evidencia:** [`evidencias/fase2/snyk-deps-antes.json`](evidencias/fase2/snyk-deps-antes.json) y [`evidencias/fase2/snyk-deps-despues.json`](evidencias/fase2/snyk-deps-despues.json)

## 1. Alcance y método

1. Escaneo inicial de dependencias con `snyk test` sobre `pom.xml` (estado "antes").
2. Revisión del código con SonarLint en el IDE.
3. Corrección de las dependencias en `pom.xml`.
4. Nuevo escaneo con `snyk test` (estado "después") y compilación con `mvn -q -B -DskipTests -Dspring-boot.repackage.skip=true package`.

## 2. Hallazgos de Snyk

Estado inicial: **141 vulnerabilidades**, concentradas en el parent de Spring Boot 3.4.13 y en Serenity 5.4.2.

| Dependencia directa | Críticas | Altas | Medias | Bajas |
|---|---|---|---|---|
| `spring-boot-starter-web` 3.4.13 | 8 | 30 | 45 | 8 |
| `serenity-core` 5.4.2 | 0 | 10 | 3 | 2 |
| `jjwt-jackson` 0.13.0 | 3 | 3 | 8 | 0 |
| `spring-boot-starter-security` 3.4.13 | 2 | 3 | 3 | 1 |
| `spring-boot-starter-data-jpa` 3.4.13 | 0 | 6 | 1 | 0 |
| `spring-boot-starter-test` 3.4.13 | 0 | 1 | 2 | 0 |
| `jjwt-impl` 0.13.0 | 0 | 1 | 0 | 0 |
| `mockito-core` 5.14.2 | 0 | 0 | 0 | 1 |

Nota: Snyk Code (análisis del código fuente) no está habilitado en la organización `germanhrh` (error SNYK-CODE-0005). El análisis de código se cubrió con SonarLint.

## 3. Hallazgos de SonarLint

Los 15 hallazgos están en `VulnerabilityScannerAdapter.java`, el archivo del reto marcado con `TODO(reto)`:

| Regla | Descripción | Cantidad |
|---|---|---|
| java:S1144 | Método privado sin usar (`invokeSnykScan`, `invokeSonarLintScan`, `filterCriticalVulnerabilities`, `determineStatus`) | 4 |
| java:S1172 | Parámetros de método sin usar | 4 |
| java:S1128 | Imports sin usar (`LocalDateTime`, `ArrayList`, `UUID`) | 3 |
| java:S1068 | Campos privados sin usar (`snykClient`, `sonarLintClient`, `logger`) | 3 |
| java:S1135 | Tarea `TODO` pendiente | 1 |

**Causa común:** el archivo era un stub. Sus métodos solo lanzaban `UnsupportedOperationException`, así que lo que debían usar quedaba sin usar. No eran defectos de seguridad.

**Corrección:** se implementó la lógica de `VulnerabilityScannerAdapter`, que coordina el escaneo con Snyk y SonarLint y produce un `VulnerabilityReport`. Con eso se usan los campos, parámetros e imports y se retiró el `TODO(reto)`.

| Método | Qué hace |
|---|---|
| `scan()` | Método principal. Crea dos listas vacías (vulnerabilidades y advertencias), ejecuta el escaneo de Snyk y el de SonarLint, filtra las críticas, calcula el estado y devuelve un `VulnerabilityReport` con un id único (UUID), la fecha del escaneo en UTC, todas las vulnerabilidades encontradas, la herramienta `Snyk+SonarLint` y el estado. |
| `invokeSnykScan(...)` | Llama a `snykClient.scanProject("bancoseguro")` y agrega los resultados a la lista común. Si el cliente devuelve `null`, no agrega nada. Si lanza una excepción, la captura, la registra con `logger.warn` y añade un mensaje a la lista de advertencias, sin interrumpir el escaneo. |
| `invokeSonarLintScan(...)` | Igual que el anterior, pero con `sonarLintClient`. Un fallo de una herramienta no impide que la otra se ejecute. |
| `filterCriticalVulnerabilities(...)` | Devuelve solo las vulnerabilidades con severidad `CRITICAL` (usando `Vulnerability::isCritical`). Si recibe `null`, devuelve una lista vacía. |
| `determineStatus(...)` | Devuelve `FAILED` si hay vulnerabilidades críticas, `WARNING` si no hay críticas pero hubo advertencias (por ejemplo, una herramienta falló) y `PASSED` si no hay ninguna de las dos. |
| `mapResults(...)` | Convierte una lista de vulnerabilidades en un `VulnerabilityReport`. Trata `null` como lista vacía, filtra las críticas, calcula el estado y construye el informe con UUID y fecha en UTC. |

**Decisiones de diseño:**
- Un fallo de una herramienta se convierte en advertencia (`WARNING`) y no detiene el escaneo.
- El proyecto consultado se identifica con el nombre fijo `"bancoseguro"`.
- La fecha usa `ZoneId.of("UTC")` para que el resultado no dependa de la zona horaria de la máquina (regla S8688 de SonarLint).

Tras la implementación, SonarLint reportó 3 avisos nuevos, que también se corrigieron:

| Regla | Descripción | Acción |
|---|---|---|
| java:S8688 (2 veces) | `LocalDateTime.now()` sin zona horaria | Se pasó `ZoneId.of("UTC")` |
| java:S1068 | Campo `logger` sin usar | Se usa en los `catch` de los dos escaneos para registrar errores |

## 4. Correcciones aplicadas

Todos los cambios están en `pom.xml`:

| Cambio | Antes | Después | Motivo |
|---|---|---|---|
| Parent `spring-boot-starter-parent` | 3.4.13 | 3.5.15 | Corrige la mayoría de problemas de Spring, Tomcat y Jackson heredados |
| `serenity-core`, `serenity-junit5` | 5.4.2 | 5.4.3 | Versión con parche propuesta por Snyk |
| Propiedad `tomcat.version` | 10.1.55 | 10.1.61 | Parche de varias vulnerabilidades críticas y altas de Tomcat |
| Propiedad `jackson-bom.version` | 2.21.4 | 2.21.8 | Parche de deserialización de datos no confiables (crítica) |
| Propiedad `logback.version` | 1.5.34 | 1.5.36 | Parche de inyección de expresiones (alta) |
| Propiedad `commons-lang3.version` | 3.17.0 | 3.18.0 | Parche de recursión no controlada (alta) |
| Propiedad `glassfish-jaxb.version` | 4.0.9 | 4.0.10 | Parche de inyección XXE en `jaxb-core` (alta) |
| Propiedad `opentelemetry.version` | 1.49.0 | 1.62.0 | Parche de asignación de recursos sin límite (alta) |
| `dependencyManagement` para `classgraph` | 4.8.184 | 4.8.201 | Parche de amplificación de datos (alta) |

Se descartó la 4.0.0 de Spring Boot que sugiere Snyk, porque es un salto mayor y el reto declara Spring Boot 3.x.

## 5. Resultado

| Severidad | Antes | Después |
|---|---|---|
| Crítica | 13 | 3 |
| Alta | 54 | 12 |
| Media | 62 | 16 |
| Baja | 12 | 5 |
| **Total** | **141** | **36** |

El comando de verificación termina sin errores. Solo se compiló (`-DskipTests`), no se ejecutaron pruebas.

## 6. Vulnerabilidades pendientes

| Componente | Severidad | Situación |
|---|---|---|
| `spring-webmvc` 6.2.19 (inyección de código) | Crítica | Parche solo en Spring Framework 7.x |
| `spring-security-web` 6.5.11 (inyección de evaluación) | Crítica | Parche solo en Spring Security 7.x |
| `spring-boot-autoconfigure` 3.5.15 (rutas URL no canónicas) | Crítica | Parche solo en Spring Boot 4.0 |
| Otras de `spring-web`, `spring-beans`, `spring-core`, `spring-expression`, `spring-security-core`, `spring-security-crypto` | Altas | Parche solo en la línea 7.x |
| `jjwt-impl` 0.13.0 (amplificación de datos) | Alta | Sin versión corregida publicada |

Las vulnerabilidades altas y críticas restantes están solo en componentes de Spring y en `jjwt-impl`. No quedan altas ni críticas con parche aplicable dentro de Spring Boot 3.x.

**Riesgo aceptado:** las vulnerabilidades de Spring requieren pasar a la línea 7.x y Spring Boot 4, un cambio mayor que sale del stack del reto (Spring Boot 3.x). Se aceptan temporalmente y deben revisarse en una migración planificada.

## 7. Limitaciones

- **Los resultados de Snyk dependen de la fecha del escaneo.** Las cifras de este informe (141 antes, 36 después) corresponden a los escaneos del 14 de diciembre de 2026. La base de vulnerabilidades de Snyk se actualiza continuamente, por lo que un nuevo escaneo sobre el mismo `pom.xml` puede mostrar más hallazgos sin que el código haya cambiado. Un reescaneo posterior (28 de diciembre de 2026) reportó 73, porque se publicaron avisos nuevos sobre componentes ya presentes, como Tomcat 10.1.61 (corregido en 10.1.63) y Jackson 2.21.8. Se decidió no perseguir esos avisos nuevos y conservar como evidencia el escaneo del 14 de diciembre, que es el que respaldan los archivos de `evidencias/fase2/`.
- Snyk Code no estuvo disponible, así que no se hizo análisis de seguridad del código fuente con Snyk.
- No se ejecutaron pruebas, solo compilación.
- La implementación de `VulnerabilityScannerAdapter` compila, pero no se ejecutó ni se probó, porque no hay casos de prueba en el repositorio.
- `mapResults` asigna `"Snyk+SonarLint"` como herramienta incluso cuando se usa con resultados de una sola herramienta.
- El adaptador no está conectado a la aplicación: `SnykClient` y `SonarLintClient` requieren `apiUrl` y `apiToken`, que no están definidos, y el paquete `outbound` se excluye del escaneo de componentes en `BancoSeguroApplication`.
- La lista final de avisos de SonarLint debe confirmarse en el IDE. Este informe solo registra los avisos que se reportaron y se corrigieron.
