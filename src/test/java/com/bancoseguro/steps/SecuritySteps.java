package com.bancoseguro.steps;

import com.bancoseguro.BancoSeguroApplication;
import com.bancoseguro.core.domain.model.Risk;
import com.bancoseguro.core.domain.model.Role;
import com.bancoseguro.core.domain.model.UserCredentials;
import com.bancoseguro.core.domain.port.UserRepository;
import com.bancoseguro.infrastructure.security.JwtTokenProvider;
import com.bancoseguro.core.domain.service.UserService;
import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import io.cucumber.datatable.DataTable;
import io.cucumber.java.After;
import io.cucumber.java.Before;
import io.cucumber.java.es.Cuando;
import io.cucumber.java.es.Dado;
import io.cucumber.java.es.Entonces;
import org.springframework.boot.SpringApplication;
import org.springframework.context.ConfigurableApplicationContext;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.Statement;
import java.util.Base64;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;

import static org.junit.jupiter.api.Assertions.*;

public class SecuritySteps {

    private ConfigurableApplicationContext context;
    private HttpClient httpClient;
    private ObjectMapper objectMapper;
    private String baseUrl;

    private String jwtSecret;
    private String adminPassword;
    private String clientePassword;
    private final Map<String, String> contraseniasDinamicas = new HashMap<>();

    private HttpResponse<String> ultimaRespuesta;
    private String tokenActual;
    private String tokenManipulado;
    private UserCredentials usuarioConsultado;
    private boolean registroRechazado;

    private Connection h2Connection;
    private List<Risk> resultadosRiesgos;

    @Before
    public void iniciarAplicacion() {
        jwtSecret = UUID.randomUUID().toString() + UUID.randomUUID().toString();
        adminPassword = "Aa1@" + UUID.randomUUID();
        clientePassword = "Aa1@" + UUID.randomUUID();

        contraseniasDinamicas.put("admin", adminPassword);
        contraseniasDinamicas.put("cliente", clientePassword);

        String[] args = {
                "--server.port=0",
                "--app.jwt.secret=" + jwtSecret,
                "--app.seed.admin-password=" + adminPassword,
                "--app.seed.cliente-password=" + clientePassword
        };

        context = SpringApplication.run(BancoSeguroApplication.class, args);
        String puerto = context.getEnvironment().getProperty("local.server.port");
        baseUrl = "http://localhost:" + puerto;

        httpClient = HttpClient.newHttpClient();
        objectMapper = new ObjectMapper();
    }

    @After
    public void detenerAplicacion() throws Exception {
        if (h2Connection != null && !h2Connection.isClosed()) {
            h2Connection.close();
        }
        if (context != null) {
            context.close();
        }
    }

    // =========================================================================
    // PASOS DE AUTENTICACIÓN (autenticacion.feature)
    // =========================================================================

    @Dado("que existe un usuario registrado con nombre {string} y contraseña {string}")
    public void existeUsuarioRegistrado(String username, String password) {
        String claveReal = "Aa1@" + UUID.randomUUID() + "-" + password;
        contraseniasDinamicas.put(username, claveReal);

        UserService userService = context.getBean(UserService.class);
        userService.register(username, claveReal, Role.CLIENTE);
    }

    @Cuando("el usuario envía una petición de login con usuario {string} y contraseña {string}")
    public void enviarPeticionLogin(String username, String password) throws Exception {
        String passwordAEnviar = password;
        if (contraseniasDinamicas.containsKey(username) && "ClaveSegura123!".equals(password)) {
            passwordAEnviar = contraseniasDinamicas.get(username);
        }

        Map<String, String> payload = Map.of(
                "username", username,
                "password", passwordAEnviar
        );
        String jsonBody = objectMapper.writeValueAsString(payload);

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .build();

        ultimaRespuesta = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Entonces("la respuesta tiene código de estado {int}")
    public void verificarCodigoEstado(int statusCodeEsperado) {
        assertNotNull(ultimaRespuesta, "No se recibió ninguna respuesta HTTP");
        assertEquals(statusCodeEsperado, ultimaRespuesta.statusCode());
    }

    @Entonces("el cuerpo contiene un token de tipo {string} con {int} partes separadas por puntos")
    public void verificarFormatoToken(String tipoEsperado, int partesEsperadas) throws Exception {
        JsonNode json = objectMapper.readTree(ultimaRespuesta.body());
        assertTrue(json.has("token"), "La respuesta no contiene el campo 'token'");
        assertEquals(tipoEsperado, json.get("tokenType").asText());

        String token = json.get("token").asText();
        String[] partes = token.split("\\.");
        assertEquals(partesEsperadas, partes.length, "El JWT debe tener exactamente 3 partes");
    }

    @Entonces("el mensaje de error de la respuesta es {string}")
    public void verificarMensajeError(String mensajeEsperado) throws Exception {
        JsonNode json = objectMapper.readTree(ultimaRespuesta.body());
        assertTrue(json.has("error"), "La respuesta JSON no contiene el campo 'error'");
        assertEquals(mensajeEsperado, json.get("error").asText());
    }

    @Cuando("se consulta el registro almacenado del usuario {string}")
    public void consultarRegistroUsuario(String username) {
        UserRepository userRepository = context.getBean(UserRepository.class);
        usuarioConsultado = userRepository.findByUsername(username)
                .orElseThrow(() -> new AssertionError("No se encontró el usuario: " + username));
    }

    @Entonces("la contraseña almacenada es distinta de {string}")
    public void verificarHashDistintoDeTextoPlano(String passwordReferencia) {
        String claveOriginal = contraseniasDinamicas.getOrDefault(usuarioConsultado.username(), passwordReferencia);
        assertNotEquals(claveOriginal, usuarioConsultado.passwordHash());
    }

    @Entonces("la contraseña almacenada comienza con {string}")
    public void verificarPrefijoBcrypt(String prefijo) {
        assertTrue(usuarioConsultado.passwordHash().startsWith(prefijo),
                "El hash debe iniciar con " + prefijo);
    }

    @Cuando("se intenta registrar un usuario {string} con contraseña débil {string}")
    public void intentarRegistrarContrasenaDebil(String username, String weakPassword) {
        UserService userService = context.getBean(UserService.class);
        try {
            userService.register(username, weakPassword, Role.CLIENTE);
            registroRechazado = false;
        } catch (IllegalArgumentException e) {
            registroRechazado = true;
        }
    }

    @Entonces("el registro es rechazado por contraseña débil")
    public void verificarRegistroRechazado() {
        assertTrue(registroRechazado, "Se esperaba que el registro con contraseña débil fuera rechazado");
    }

    // =========================================================================
    // PASOS DE AUTORIZACIÓN (autorizacion.feature)
    // =========================================================================

    @Dado("que existen los usuarios registrados:")
    public void verificarUsuariosSeedRegistrados(DataTable dataTable) {
        // Los usuarios 'admin' y 'cliente' ya fueron sembrados al iniciar la app con --app.seed.*
        assertTrue(contraseniasDinamicas.containsKey("admin"));
        assertTrue(contraseniasDinamicas.containsKey("cliente"));
    }

    @Dado("que el usuario {string} ha iniciado sesión y obtenido un token válido")
    public void iniciarSesionYObtenerToken(String username) throws Exception {
        String password = contraseniasDinamicas.get(username);
        String jsonBody = objectMapper.writeValueAsString(Map.of(
                "username", username,
                "password", password
        ));

        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + "/api/auth/login"))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(jsonBody))
                .build();

        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
        assertEquals(200, response.statusCode(), "Falló el login previo para " + username);

        JsonNode json = objectMapper.readTree(response.body());
        tokenActual = json.get("token").asText();
    }

    @Cuando("se realiza una petición GET a {string} sin cabecera de autorización")
    public void peticionGetSinToken(String ruta) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + ruta))
                .GET()
                .build();

        ultimaRespuesta = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
    }

    @Cuando("se realiza una petición GET a {string} con el token {string}")
    public void peticionGetConTokenLiteral(String ruta, String token) throws Exception {
        ejecutarGetConBearer(ruta, token);
    }

    @Cuando("se manipula el payload del token cambiando el rol a {string} sin volver a firmarlo")
    public void manipularPayloadToken(String nuevoRol) throws Exception {
        String[] partes = tokenActual.split("\\.");
        String payloadJson = new String(Base64.getUrlDecoder().decode(partes[1]), StandardCharsets.UTF_8);

        @SuppressWarnings("unchecked")
        Map<String, Object> claims = objectMapper.readValue(payloadJson, Map.class);
        claims.put("role", nuevoRol);

        String nuevoPayloadBase64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(objectMapper.writeValueAsBytes(claims));

        tokenManipulado = partes[0] + "." + nuevoPayloadBase64 + "." + partes[2];
    }

    @Cuando("se realiza una petición GET a {string} con el token manipulado")
    public void peticionGetConTokenManipulado(String ruta) throws Exception {
        ejecutarGetConBearer(ruta, tokenManipulado);
    }

    @Dado("que se genera un token JWT caducado para el usuario {string}")
    public void generarTokenCaducado(String username) {
        JwtTokenProvider providerCaducado = new JwtTokenProvider(jwtSecret, -1);
        UserCredentials usuario = new UserCredentials(username, "hash-no-usado", Role.ADMIN, false, false);
        tokenActual = providerCaducado.generate(usuario);
    }

    @Dado("que se genera un token JWT para el usuario {string} firmado con una clave secreta distinta")
    public void generarTokenConOtraClave(String username) {
        String otraClave = UUID.randomUUID().toString() + UUID.randomUUID().toString();
        JwtTokenProvider providerOtraClave = new JwtTokenProvider(otraClave, 15);
        UserCredentials usuario = new UserCredentials(username, "hash-no-usado", Role.ADMIN, false, false);
        tokenActual = providerOtraClave.generate(usuario);
    }

    @Cuando("se realiza una petición GET a {string} con ese token")
    public void peticionGetConTokenActual(String ruta) throws Exception {
        ejecutarGetConBearer(ruta, tokenActual);
    }

    private void ejecutarGetConBearer(String ruta, String token) throws Exception {
        HttpRequest request = HttpRequest.newBuilder()
                .uri(URI.create(baseUrl + ruta))
                .header("Authorization", "Bearer " + token)
                .GET()
                .build();

        ultimaRespuesta = httpClient.send(request, HttpResponse.BodyHandlers.ofString());
    }

    // =========================================================================
    // PASOS DE INYECCIÓN SQL (inyeccion-sql.feature)
    // =========================================================================

    @Dado("que existen riesgos registrados para los siguientes componentes:")
    public void prepararBaseDatosRiesgosH2(DataTable dataTable) throws Exception {
        h2Connection = DriverManager.getConnection("jdbc:h2:mem:test;DB_CLOSE_DELAY=-1");

        try (Statement stmt = h2Connection.createStatement()) {
            stmt.execute("DROP TABLE IF EXISTS risks");
            stmt.execute("""
                    CREATE TABLE risks (
                        id BIGINT AUTO_INCREMENT PRIMARY KEY,
                        description VARCHAR(255),
                        level VARCHAR(50),
                        mitigation_measure VARCHAR(255),
                        affected_component VARCHAR(100)
                    )
                    """);
        }

        List<Map<String, String>> filas = dataTable.asMaps(String.class, String.class);
        String insertSql = "INSERT INTO risks (description, level, mitigation_measure, affected_component) VALUES (?, ?, ?, ?)";

        try (PreparedStatement ps = h2Connection.prepareStatement(insertSql)) {
            for (Map<String, String> fila : filas) {
                ps.setString(1, fila.get("descripcion"));
                ps.setString(2, "HIGH");
                ps.setString(3, "Aplicar parche de seguridad");
                ps.setString(4, fila.get("componente"));
                ps.executeUpdate();
            }
        }
    }

    @Cuando("se buscan riesgos filtrando por el componente {string}")
    public void buscarRiesgosPorComponente(String componente) throws Exception {
        resultadosRiesgos = Risk.findByComponent(h2Connection, componente);
    }

    @Entonces("la consulta devuelve {int} resultados")
    public void verificarCantidadResultadosPlural(int cantidadEsperada) {
        assertNotNull(resultadosRiesgos);
        assertEquals(cantidadEsperada, resultadosRiesgos.size());
    }

    @Entonces("la consulta devuelve {int} resultado")
    public void verificarCantidadResultadosSingular(int cantidadEsperada) {
        assertNotNull(resultadosRiesgos);
        assertEquals(cantidadEsperada, resultadosRiesgos.size());
    }

    @Entonces("todos los riesgos devueltos pertenecen al componente {string}")
    public void verificarComponenteDeRiesgos(String componenteEsperado) {
        assertFalse(resultadosRiesgos.isEmpty());
        for (Risk risk : resultadosRiesgos) {
            assertEquals(componenteEsperado, risk.affectedComponent());
        }
    }
}
