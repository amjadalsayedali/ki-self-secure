package dev.kiselfsecure.gateway.live;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kiselfsecure.gateway.audit.AuditLog;
import dev.kiselfsecure.gateway.audit.AuditRecord;
import dev.kiselfsecure.gateway.audit.AuditRecord.Kind;
import dev.kiselfsecure.gateway.support.Json;
import java.io.IOException;
import java.net.Socket;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.boot.test.web.server.LocalManagementPort;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;

/** The live view on the management port (ADR-010). The tool servers of ../config are not running here. */
@Testcontainers
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT,
        properties = {"management.server.port=0", "kss.config-dir=../config", "kss.live.enabled=true"})
class LiveViewIT {

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine")
            .withDatabaseName("kss")
            .withEnv("KSS_DB_OWNER_PASSWORD", "test-owner-pw")
            .withEnv("KSS_DB_APP_PASSWORD", "test-app-pw")
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("../deploy/compose/postgres/init-roles.sh"), 0755),
                    "/docker-entrypoint-initdb.d/init-roles.sh");

    @DynamicPropertySource
    static void database(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> POSTGRES.getJdbcUrl() + "&currentSchema=kss");
        registry.add("spring.datasource.username", () -> "kss_app");
        registry.add("spring.datasource.password", () -> "test-app-pw");
        registry.add("spring.flyway.user", () -> "kss_owner");
        registry.add("spring.flyway.password", () -> "test-owner-pw");
    }

    @LocalManagementPort
    int managementPort;

    @LocalServerPort
    int publicPort;

    @Autowired
    AuditLog audit;

    private final HttpClient http = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();

    @Test
    void servesThePageWithAStrictPolicyOnTheManagementPortOnly() throws Exception {
        HttpResponse<String> page = send(managementPort, HttpRequest.newBuilder(), "/live/");
        assertThat(page.statusCode()).isEqualTo(200);
        assertThat(page.body()).contains("live.js");
        assertThat(page.headers().firstValue("Content-Security-Policy")).hasValue(LiveServlet.CSP);

        assertThat(send(managementPort, HttpRequest.newBuilder(), "/live/application.yml").statusCode()).isEqualTo(404);
        assertThat(send(publicPort, HttpRequest.newBuilder(), "/live/").statusCode()).isEqualTo(404);
        assertThat(send(publicPort, HttpRequest.newBuilder(), "/live/api/feed").statusCode()).isEqualTo(404);
    }

    @Test
    void refusesForeignHostNames() throws Exception {
        assertThat(statusLineFor("evil.example:" + managementPort)).contains(" 403");
        assertThat(statusLineFor("localhost.evil.example")).contains(" 403");
        assertThat(statusLineFor("127.0.0.1:" + managementPort)).contains(" 200");
    }

    @Test
    void feedCountsCallsAndReturnsOnlyNewEntries() throws Exception {
        JsonNode before = feed(0);
        long head = before.get("head").asLong();
        audit.append(AuditRecord.of(Kind.DECISION).agent("support-bot").target("mail", "tools/call", "send_email")
                .verdict("DENY", "POLICY", "r", "RULE_DENY").arguments(Json.object().put("to", "very-private")).build());
        audit.append(AuditRecord.of(Kind.RESULT).agent("support-bot").target("mail", "tools/call", "read_email")
                .verdict("REDACT", "INSPECTION", null, "INJECTION_PATTERN").build());
        audit.append(AuditRecord.of(Kind.DECISION).agent("support-bot").target("mail", "tools/list", null)
                .verdict("ALLOW", "PIPELINE", null, null).build());

        JsonNode after = feed(head);
        assertThat(after.get("entries").size()).isEqualTo(3);
        assertThat(after.get("healthy").asBoolean()).isTrue();
        assertThat(after.at("/totals/checked").asLong()).isEqualTo(before.at("/totals/checked").asLong() + 1);
        assertThat(after.at("/totals/blocked/RULE_DENY").asLong()).isEqualTo(1);
        assertThat(after.at("/totals/cleaned/INJECTION_PATTERN").asLong()).isEqualTo(1);
        assertThat(after.toString()).doesNotContain("very-private");
        assertThat(feed(after.get("head").asLong()).get("entries").size()).isZero();
    }

    @Test
    void selfTestIsStoppedLoggedAndNotCounted() throws Exception {
        JsonNode before = feed(0);
        assertThat(send(managementPort, HttpRequest.newBuilder().POST(HttpRequest.BodyPublishers.noBody()),
                "/live/api/selftest").statusCode()).as("without the custom header").isEqualTo(403);

        HttpResponse<String> res = send(managementPort, HttpRequest.newBuilder()
                .header(LiveServlet.SELF_TEST_HEADER, "1").POST(HttpRequest.BodyPublishers.noBody()), "/live/api/selftest");
        assertThat(res.statusCode()).isEqualTo(200);
        JsonNode checks = Json.STRICT.readTree(res.body()).get("checks");
        assertThat(checks.size()).isEqualTo(3);
        checks.values().forEach(c -> assertThat(c.get("stopped").asBoolean()).as(c.toString()).isTrue());

        JsonNode after = feed(before.get("head").asLong());
        assertThat(after.get("entries").values()).filteredOn(e -> e.path("selfTest").asBoolean(false)).hasSize(3);
        assertThat(after.at("/totals/blocked").has("PII_DETECTED")).isFalse();
    }

    private JsonNode feed(long after) throws Exception {
        HttpResponse<String> r = send(managementPort, HttpRequest.newBuilder(), "/live/api/feed?after=" + after);
        assertThat(r.statusCode()).isEqualTo(200);
        return Json.STRICT.readTree(r.body());
    }

    private HttpResponse<String> send(int port, HttpRequest.Builder b, String path) throws Exception {
        return http.send(b.uri(URI.create("http://localhost:" + port + path)).build(), HttpResponse.BodyHandlers.ofString());
    }

    /** Raw socket, because HttpClient does not let a caller set the Host header. */
    private String statusLineFor(String host) throws IOException {
        try (Socket s = new Socket("127.0.0.1", managementPort)) {
            s.getOutputStream().write(("GET /live/api/feed HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n")
                    .getBytes(StandardCharsets.US_ASCII));
            return new String(s.getInputStream().readAllBytes(), StandardCharsets.UTF_8).lines().findFirst().orElse("");
        }
    }
}
