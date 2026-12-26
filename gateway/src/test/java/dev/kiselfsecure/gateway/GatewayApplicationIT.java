package dev.kiselfsecure.gateway;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.file.Path;

import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

/**
 * Starts the empty gateway against a real PostgreSQL 17 with the same role setup as Docker Compose.
 */
@Testcontainers
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT,
        properties = {"management.server.port=0", "kss.config-dir=../config"})
class GatewayApplicationIT {

    private static final String OWNER_PW = "test-owner-pw";
    private static final String APP_PW = "test-app-pw";

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine")
            .withDatabaseName("kss")
            .withEnv("KSS_DB_OWNER_PASSWORD", OWNER_PW)
            .withEnv("KSS_DB_APP_PASSWORD", APP_PW)
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("../deploy/compose/postgres/init-roles.sh"), 0755),
                    "/docker-entrypoint-initdb.d/init-roles.sh");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> POSTGRES.getJdbcUrl() + "&currentSchema=kss");
        registry.add("spring.datasource.username", () -> "kss_app");
        registry.add("spring.datasource.password", () -> APP_PW);
        registry.add("spring.flyway.user", () -> "kss_owner");
        registry.add("spring.flyway.password", () -> OWNER_PW);
    }

    @LocalManagementPort
    int managementPort;

    @Autowired
    JdbcClient jdbc;

    @Test
    void healthEndpointIsUp() throws Exception {
        HttpResponse<String> response;
        try (HttpClient client = HttpClient.newHttpClient()) {
            response = client.send(
                    HttpRequest.newBuilder(URI.create("http://localhost:" + managementPort + "/actuator/health")).build(),
                    HttpResponse.BodyHandlers.ofString());
        }
        assertThat(response.statusCode()).isEqualTo(200);
        assertThat(response.body()).contains("\"status\":\"UP\"");
    }

    @Test
    void liveViewIsOffByDefault() throws Exception {
        try (HttpClient client = HttpClient.newHttpClient()) {
            assertThat(client.send(
                    HttpRequest.newBuilder(URI.create("http://localhost:" + managementPort + "/live/")).build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode()).isEqualTo(404);
        }
    }

    @Test
    void appRoleCanAppendButNotModifyAuditEntries() {
        // The gateway itself wrote CONFIG_LOADED at start (seq 1).
        assertThat(jdbc.sql("SELECT kind FROM audit_entry WHERE seq = 1").query(String.class).single())
                .isEqualTo("CONFIG_LOADED");
        jdbc.sql("""
                INSERT INTO audit_entry (seq, kind, ts, canonical, prev_hash, entry_hash)
                VALUES (1000, 'TEST', now(), '\\x00', '\\x00', '\\x00')
                """).update();
        assertThat(jdbc.sql("SELECT count(*) FROM audit_entry").query(Long.class).single()).isEqualTo(2L);

        assertThatThrownBy(() -> jdbc.sql("UPDATE audit_entry SET kind = 'X'").update())
                .hasMessageContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("DELETE FROM audit_entry").update())
                .hasMessageContaining("permission denied");
        assertThatThrownBy(() -> jdbc.sql("CREATE TABLE evil (id int)").update())
                .hasMessageContaining("permission denied");
    }
}
