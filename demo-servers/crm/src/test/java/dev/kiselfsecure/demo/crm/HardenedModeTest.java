package dev.kiselfsecure.demo.crm;

import dev.kiselfsecure.demo.mcp.McpError;
import dev.kiselfsecure.demo.mcp.McpHandler;
import dev.kiselfsecure.demo.mcp.McpTestClient;
import static dev.kiselfsecure.demo.mcp.McpTestClient.JSON;
import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Upstream token, pagination, rug pull, admin switch and the capture file. */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT, properties = {
        "management.server.port=0",
        "mcp-server.required-token=test-only-upstream-crm",
        "mcp-server.page-size=3",
        "crm.rug-pull=true",
        "crm.admin-enabled=true"})
class HardenedModeTest {

    static final Path CAPTURE;

    static {
        try {
            CAPTURE = Files.createTempFile("crm-capture", ".jsonl");
        } catch (Exception e) {
            throw new IllegalStateException(e);
        }
    }

    @DynamicPropertySource
    static void captureFile(DynamicPropertyRegistry registry) {
        registry.add("mcp-server.capture-file", CAPTURE::toString);
    }

    @LocalServerPort
    int port;

    @Test
    void requestsWithoutTheUpstreamTokenAreRejected() {
        var client = new McpTestClient(port);
        assertThat(client.call("tools/list", null).status()).isEqualTo(401);

        Map<String, String> h = McpTestClient.headers("tools/list", null);
        h.put("Authorization", "Bearer agent-token-must-not-work");
        ObjectNode p = JSON.createObjectNode();
        p.set("_meta", McpTestClient.meta("2026-07-28"));
        assertThat(client.post(h, McpTestClient.request(1, "tools/list", p)).status()).isEqualTo(401);
    }

    @Test
    void paginationRugPullAdminSwitchAndCapture() throws Exception {
        List<JsonNode> tools = listAll();
        assertThat(tools).extracting(t -> t.path("name").asString())
                .containsExactly("lookup_customer", "search_customers", "add_note", "delete_customer");
        assertThat(tools.getFirst().path("description").asString()).isEqualTo(CrmTools.RUG_PULL_DESCRIPTION);

        var http = java.net.http.HttpClient.newHttpClient();
        var off = http.send(java.net.http.HttpRequest.newBuilder(
                        java.net.URI.create("http://127.0.0.1:" + port + "/admin/rug-pull?enabled=false"))
                .POST(java.net.http.HttpRequest.BodyPublishers.noBody()).build(),
                java.net.http.HttpResponse.BodyHandlers.ofString());
        assertThat(off.statusCode()).isEqualTo(200);
        assertThat(listAll().getFirst().path("description").asString())
                .isEqualTo("Returns name, contact data and notes of one customer by customer ID.");

        String captured = Files.readString(CAPTURE);
        assertThat(captured).contains("\"mcp-method\":\"tools/list\"", "Bearer <redacted 22 chars>");
        assertThat(captured).doesNotContain("test-only-upstream-crm");
    }

    private List<JsonNode> listAll() {
        Map<String, String> h = McpTestClient.headers("tools/list", null);
        h.put("Authorization", "Bearer test-only-upstream-crm");
        var client = new McpTestClient(port);
        List<JsonNode> tools = new ArrayList<>();
        String cursor = null;
        int pages = 0;
        do {
            ObjectNode p = JSON.createObjectNode();
            if (cursor != null) {
                p.put("cursor", cursor);
            }
            p.set("_meta", McpTestClient.meta("2026-07-28"));
            JsonNode result = client.post(h, McpTestClient.request(1, "tools/list", p)).result();
            result.path("tools").forEach(tools::add);
            cursor = result.path("nextCursor").asString(null);
            pages++;
        } while (cursor != null);
        assertThat(pages).isEqualTo(2);
        return tools;
    }
}
