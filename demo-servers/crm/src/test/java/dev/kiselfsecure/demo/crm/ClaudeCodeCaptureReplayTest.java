package dev.kiselfsecure.demo.crm;

import dev.kiselfsecure.demo.mcp.McpError;
import dev.kiselfsecure.demo.mcp.McpHandler;
import dev.kiselfsecure.demo.mcp.McpTestClient;
import static org.assertj.core.api.Assertions.assertThat;

import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.core.io.ClassPathResource;
import tools.jackson.databind.JsonNode;

/**
 * Replays the requests Claude Code 2.1.352 really sent (captured on 18.12.2026, credentials
 * masked) and checks the server still accepts them. Guards against drifting away from what the
 * real client does.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = "management.server.port=0")
class ClaudeCodeCaptureReplayTest {

    /** Hop-by-hop or computed headers the HTTP client sets itself. */
    private static final Set<String> SKIP = Set.of("host", "content-length", "connection", "authorization", "accept-encoding");

    @LocalServerPort
    int port;

    @Test
    void capturedClaudeCodeRequestsAreAccepted() throws Exception {
        var client = new McpTestClient(port);
        int replayed = 0;
        try (var reader = new BufferedReader(new InputStreamReader(
                new ClassPathResource("captures/claude-code-2.1.352-discover-list.jsonl").getInputStream(),
                StandardCharsets.UTF_8))) {
            String line;
            while ((line = reader.readLine()) != null) {
                JsonNode rec = McpTestClient.JSON.readTree(line);
                Map<String, String> headers = new LinkedHashMap<>();
                rec.path("headers").properties().forEach(e -> {
                    if (!SKIP.contains(e.getKey())) {
                        headers.put(e.getKey(), e.getValue().asString());
                    }
                });
                var r = client.post(headers, rec.path("body").toString());
                assertThat(r.status()).as(rec.path("body").path("method").asString()).isEqualTo(200);
                assertThat(r.json().has("result")).isTrue();
                assertThat(r.json().path("id")).isEqualTo(rec.path("body").path("id"));
                replayed++;
            }
        }
        assertThat(replayed).isEqualTo(2);
    }
}
