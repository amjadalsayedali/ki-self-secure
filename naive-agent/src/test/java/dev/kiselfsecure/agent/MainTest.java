package dev.kiselfsecure.agent;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

class MainTest {

    FakeMcpServer crm;
    ByteArrayOutputStream out = new ByteArrayOutputStream();
    ByteArrayOutputStream err = new ByteArrayOutputStream();

    @BeforeEach
    void start() throws Exception {
        crm = new FakeMcpServer().tool("lookup_customer", "Returns a customer.");
    }

    @AfterEach
    void stop() {
        crm.close();
    }

    int run(Map<String, String> env, String... args) {
        return Main.run(args, new PrintStream(out, true, StandardCharsets.UTF_8),
                new PrintStream(err, true, StandardCharsets.UTF_8), env);
    }

    @Test
    void sendsCloudflareAccessHeadersFromEnvironmentOnEveryRequest() {
        int code = run(Map.of("KSS_TOKEN", "agent-token", "CF_ACCESS_CLIENT_ID", "id.access",
                        "CF_ACCESS_CLIENT_SECRET", "s3cr3t"),
                "--server", "crm=" + crm.uri(), "call", "crm", "lookup_customer", "{\"customer_id\":\"K-1001\"}");
        assertThat(code).isZero();
        assertThat(crm.received).hasSize(3).allSatisfy(r -> {
            assertThat(r.header("CF-Access-Client-Id")).isEqualTo("id.access");
            assertThat(r.header("CF-Access-Client-Secret")).isEqualTo("s3cr3t");
            assertThat(r.header("Authorization")).isEqualTo("Bearer agent-token");
        });
        assertThat(out.toString(StandardCharsets.UTF_8)).doesNotContain("s3cr3t");
    }

    @Test
    void noAccessHeadersWithoutBothVariables() {
        run(Map.of("CF_ACCESS_CLIENT_ID", "id.access"), "--server", "crm=" + crm.uri(), "list");
        assertThat(crm.received).isNotEmpty().allSatisfy(r -> assertThat(r.header("CF-Access-Client-Id")).isNull());
    }

    @Test
    void headerOption() {
        int code = run(Map.of(), "--server", "crm=" + crm.uri(), "--header", "X-Demo: act-1b", "list");
        assertThat(code).isZero();
        assertThat(crm.received).allSatisfy(r -> assertThat(r.header("X-Demo")).isEqualTo("act-1b"));
    }

    @Test
    void protocolHeadersCannotBeOverridden() {
        assertThat(run(Map.of(), "--server", "crm=" + crm.uri(), "--header", "Mcp-Name: delete_customer", "list"))
                .isEqualTo(2);
        assertThat(run(Map.of(), "--server", "crm=" + crm.uri(), "--header", "Authorization: Bearer x", "list"))
                .isEqualTo(2);
        assertThat(run(Map.of(), "--server", "crm=" + crm.uri(), "--header", "no-colon", "list")).isEqualTo(2);
        assertThat(crm.received).isEmpty();
    }
}
