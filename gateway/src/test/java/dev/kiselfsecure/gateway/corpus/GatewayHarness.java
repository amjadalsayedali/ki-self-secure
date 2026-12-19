package dev.kiselfsecure.gateway.corpus;

import dev.kiselfsecure.gateway.GatewayApplication;
import dev.kiselfsecure.gateway.pinning.PinStore;
import dev.kiselfsecure.gateway.pinning.ToolCatalog;
import dev.kiselfsecure.gateway.policy.UntrustedInputTracker;
import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.Json;
import java.io.IOException;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.stream.Stream;
import org.springframework.boot.builder.SpringApplicationBuilder;
import org.springframework.context.ConfigurableApplicationContext;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;

/**
 * Starts the real gateway (Spring Boot, own port) against PostgreSQL 17 (Testcontainers, same role
 * setup as Compose) and one {@link MockUpstream} per fixture upstream. Configuration comes from the
 * attack-corpus fixtures (runner contract item 2).
 */
public final class GatewayHarness implements AutoCloseable {

    public static final Path CORPUS = Path.of("../attack-suite/src/test/resources/corpus");
    static final String OWNER_PW = "test-owner-pw";
    static final String APP_PW = "test-app-pw";

    private static PostgreSQLContainer postgres;

    final Map<String, MockUpstream> mocks = new LinkedHashMap<>();
    final Map<String, String> agentTokens = new LinkedHashMap<>();
    final Map<String, String> upstreamSecrets = new LinkedHashMap<>();
    private final ConfigurableApplicationContext ctx;
    private final int port;
    private final HttpClient http = HttpClient.newBuilder().proxy(HttpClient.Builder.NO_PROXY).build();

    public static synchronized PostgreSQLContainer postgres() {
        if (postgres == null) {
            postgres = new PostgreSQLContainer("postgres:17-alpine")
                    .withDatabaseName("kss")
                    .withEnv("KSS_DB_OWNER_PASSWORD", OWNER_PW)
                    .withEnv("KSS_DB_APP_PASSWORD", APP_PW)
                    .withCopyFileToContainer(
                            MountableFile.forHostPath(Path.of("../deploy/compose/postgres/init-roles.sh"), 0755),
                            "/docker-entrypoint-initdb.d/init-roles.sh");
            postgres.start();
        }
        return postgres;
    }

    public GatewayHarness(String profile) throws IOException {
        Path fixtures = CORPUS.resolve("fixtures");
        Path config = Files.createTempDirectory("kss-config-");

        StringBuilder agents = new StringBuilder("agents:\n");
        for (JsonNode a : ConfigFiles.readYaml(fixtures.resolve("agents.yaml")).get("agents").values()) {
            agentTokens.put(a.get("id").asString(), a.get("testToken").asString());
            agents.append("  - id: ").append(a.get("id").asString())
                    .append("\n    tokenSha256: \"").append(a.get("tokenSha256").asString()).append("\"\n");
        }
        Files.writeString(config.resolve("agents.yaml"), agents);

        List<String> props = new ArrayList<>();
        StringBuilder upstreams = new StringBuilder("upstreams:\n");
        for (JsonNode u : ConfigFiles.readYaml(fixtures.resolve("upstreams.yaml")).get("upstreams").values()) {
            String name = u.get("name").asString();
            ArrayNode tools = (ArrayNode) Json.STRICT.readTree(fixtures.resolve(u.get("tools").asString()).toFile());
            MockUpstream mock = new MockUpstream(name, tools);
            mocks.put(name, mock);
            String env = "KSS_TEST_UPSTREAM_SECRET_" + name.toUpperCase();
            upstreamSecrets.put(name, u.path("auth").path("testSecret").asString());
            props.add(env + "=" + upstreamSecrets.get(name));
            upstreams.append("  - name: ").append(name).append("\n    url: ").append(mock.url())
                    .append("\n    timeout: 5s\n    auth: { secretEnv: ").append(env).append(" }\n");
        }
        Files.writeString(config.resolve("upstreams.yaml"), upstreams);
        Files.copy(fixtures.resolve("pins.yaml"), config.resolve("pins.yaml"));
        Files.createDirectory(config.resolve("inspection"));
        Files.copy(fixtures.resolve("inspection/injection-patterns.yaml"), config.resolve("inspection/injection-patterns.yaml"));
        Files.createDirectory(config.resolve("policies"));
        try (Stream<Path> files = Files.list(fixtures.resolve("policies"))) {
            for (Path p : files.toList()) {
                Files.copy(p, config.resolve("policies").resolve(p.getFileName()));
            }
        }

        PostgreSQLContainer pg = postgres();
        props.addAll(List.of(
                "server.port=0",
                "management.server.port=0",
                "kss.config-dir=" + config,
                "spring.datasource.url=" + pg.getJdbcUrl() + "&currentSchema=kss",
                "spring.datasource.username=kss_app",
                "spring.datasource.password=" + APP_PW,
                "spring.flyway.user=kss_owner",
                "spring.flyway.password=" + OWNER_PW));
        ctx = new SpringApplicationBuilder(GatewayApplication.class)
                .profiles(profile)
                // Command-line arguments: they override application.yml, default properties would not.
                .run(props.stream().map(p -> "--" + p).toArray(String[]::new));
        port = Integer.parseInt(ctx.getEnvironment().getProperty("local.server.port"));
    }

    /** Fresh state per case (runner contract item 1); the audit table is append-only, so callers use seq marks. */
    public void resetState() {
        ctx.getBean(ToolCatalog.class).clear();
        ctx.getBean(PinStore.class).clearTrustOnFirstUse();
        ctx.getBean(UntrustedInputTracker.class).clear();
        mocks.values().forEach(m -> m.reset(null));
    }

    public <T> T bean(Class<T> type) {
        return ctx.getBean(type);
    }

    public HttpResponse<String> post(String upstream, Map<String, String> headers, byte[] body) throws IOException, InterruptedException {
        HttpRequest.Builder b = HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/mcp/" + upstream))
                .POST(HttpRequest.BodyPublishers.ofByteArray(body));
        headers.forEach(b::header);
        return http.send(b.build(), HttpResponse.BodyHandlers.ofString(StandardCharsets.UTF_8));
    }

    /** One audit row as the runner sees it. */
    public record Row(long seq, String kind, String verdict, String stage, String ruleId, String reason, JsonNode canonical, String raw) {}

    public static long auditHead() throws SQLException {
        try (Connection c = appConnection(); ResultSet rs = c.createStatement().executeQuery("SELECT coalesce(max(seq), 0) FROM audit_entry")) {
            rs.next();
            return rs.getLong(1);
        }
    }

    public static List<Row> auditAfter(long seq) throws SQLException {
        List<Row> rows = new ArrayList<>();
        try (Connection c = appConnection();
             PreparedStatement ps = c.prepareStatement("SELECT seq, kind, verdict, stage, rule_id, reason, canonical, "
                     + "coalesce(args_summary::text, '') AS args FROM audit_entry WHERE seq > ? ORDER BY seq")) {
            ps.setLong(1, seq);
            try (ResultSet rs = ps.executeQuery()) {
                while (rs.next()) {
                    String canonical = new String(rs.getBytes("canonical"), StandardCharsets.UTF_8);
                    rows.add(new Row(rs.getLong("seq"), rs.getString("kind"), rs.getString("verdict"), rs.getString("stage"),
                            rs.getString("rule_id"), rs.getString("reason"), Json.STRICT.readTree(canonical),
                            canonical + rs.getString("args")));
                }
            }
        }
        return rows;
    }

    public static Connection appConnection() throws SQLException {
        return DriverManager.getConnection(postgres().getJdbcUrl() + "&currentSchema=kss", "kss_app", APP_PW);
    }

    public static Connection ownerConnection() throws SQLException {
        return DriverManager.getConnection(postgres().getJdbcUrl() + "&currentSchema=kss", "kss_owner", OWNER_PW);
    }

    @Override
    public void close() {
        ctx.close();
        mocks.values().forEach(MockUpstream::close);
    }
}
