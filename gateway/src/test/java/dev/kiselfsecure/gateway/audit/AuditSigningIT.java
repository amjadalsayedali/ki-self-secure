package dev.kiselfsecure.gateway.audit;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.util.Base64;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.context.SpringBootTest.WebEnvironment;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.testcontainers.junit.jupiter.Container;
import org.testcontainers.junit.jupiter.Testcontainers;
import org.testcontainers.postgresql.PostgreSQLContainer;
import org.testcontainers.utility.MountableFile;

/** The gateway with a signing key against real PostgreSQL: start checkpoint, verify, signed export (ADR-009). */
@Testcontainers
@SpringBootTest(webEnvironment = WebEnvironment.RANDOM_PORT,
        properties = {"management.server.port=0", "kss.config-dir=../config", "kss.audit.signing.required=true"})
class AuditSigningIT {

    private static final String OWNER_PW = "test-owner-pw";
    private static final String APP_PW = "test-app-pw";
    private static final Path KEYS;

    static {
        try {
            KEYS = Files.createTempDirectory("kss-audit-keys");
            KeyPair kp = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
            Files.writeString(KEYS.resolve("audit-signing.pem"), "-----BEGIN PRIVATE KEY-----\n"
                    + Base64.getMimeEncoder().encodeToString(kp.getPrivate().getEncoded()) + "\n-----END PRIVATE KEY-----\n");
            Files.writeString(KEYS.resolve("audit-signing.pub.pem"), AuditSigner.publicKeyPem(kp.getPublic()));
        } catch (Exception e) {
            throw new ExceptionInInitializerError(e);
        }
    }

    @Container
    static final PostgreSQLContainer POSTGRES = new PostgreSQLContainer("postgres:17-alpine")
            .withDatabaseName("kss")
            .withEnv("KSS_DB_OWNER_PASSWORD", OWNER_PW)
            .withEnv("KSS_DB_APP_PASSWORD", APP_PW)
            .withCopyFileToContainer(
                    MountableFile.forHostPath(Path.of("../deploy/compose/postgres/init-roles.sh"), 0755),
                    "/docker-entrypoint-initdb.d/init-roles.sh");

    @DynamicPropertySource
    static void properties(DynamicPropertyRegistry registry) {
        registry.add("spring.datasource.url", () -> POSTGRES.getJdbcUrl() + "&currentSchema=kss");
        registry.add("spring.datasource.username", () -> "kss_app");
        registry.add("spring.datasource.password", () -> APP_PW);
        registry.add("spring.flyway.user", () -> "kss_owner");
        registry.add("spring.flyway.password", () -> OWNER_PW);
        registry.add("kss.audit.signing.private-key-file", () -> KEYS.resolve("audit-signing.pem").toString());
        registry.add("kss.audit.signing.public-key-file", () -> KEYS.resolve("audit-signing.pub.pem").toString());
        registry.add("kss.audit.anchor-file", () -> KEYS.resolve("anchor/audit-anchor").toString());
    }

    @Autowired
    JdbcClient jdbc;

    @Autowired
    AuditVerifier verifier;

    @Autowired
    AuditExporter exporter;

    @Autowired
    AuditSigner signer;

    @Test
    void startWritesACheckpointAndTheChainVerifies() {
        assertThat(jdbc.sql("SELECT kind FROM audit_entry ORDER BY seq").query(String.class).list())
                .startsWith("CONFIG_LOADED", "CHECKPOINT");
        AuditVerifier.Report r = verifier.verify();
        assertThat(r.errors()).isEmpty();
        assertThat(r.checkpoints()).isGreaterThanOrEqualTo(1);
        assertThat(r.signedThroughSeq()).isGreaterThanOrEqualTo(1);
        assertThat(r.anchor()).isNotNull();
        assertThat(Files.exists(KEYS.resolve("anchor/audit-anchor"))).isTrue();

        ByteArrayOutputStream buf = new ByteArrayOutputStream();
        exporter.export(new PrintStream(buf, true, StandardCharsets.UTF_8));
        assertThat(buf.toString(StandardCharsets.UTF_8)).contains("\"kss-audit-export/v1\"").contains(signer.keyId());
    }
}
