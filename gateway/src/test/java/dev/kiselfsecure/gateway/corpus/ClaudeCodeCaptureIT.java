package dev.kiselfsecure.gateway.corpus;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kiselfsecure.gateway.audit.AuditVerifier;
import dev.kiselfsecure.gateway.support.Json;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.sql.Connection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.TestInstance;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Replays what Claude Code 2.1.352 really sent (T-03 capture, architektur.md §4.2a) through the
 * gateway and checks the answers it expects, plus the protocol rules agreed for 2026-07-28 and the
 * tamper test for the audit chain (ADR-004).
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class ClaudeCodeCaptureIT {

    static final Path CAPTURE = Path.of("../demo-servers/crm/src/test/resources/captures/claude-code-2.1.352-discover-list.jsonl");
    private static final Set<String> SKIP_HEADERS = Set.of("host", "content-length", "connection", "accept-encoding", "authorization");

    private GatewayHarness gw;

    @BeforeAll
    void start() throws Exception {
        gw = new GatewayHarness("prod");
    }

    @AfterAll
    void stop() {
        gw.close();
    }

    private Map<String, String> auth() {
        return Map.of("Authorization", "Bearer " + gw.agentTokens.get("support-bot"));
    }

    private JsonNode send(Map<String, String> headers, String body, int expectedStatus) throws Exception {
        Map<String, String> h = new LinkedHashMap<>(headers);
        h.putAll(auth());
        HttpResponse<String> r = gw.post("crm", h, body.getBytes(StandardCharsets.UTF_8));
        assertThat(r.statusCode()).as(r.body()).isEqualTo(expectedStatus);
        return Json.STRICT.readTree(r.body());
    }

    private static Map<String, String> headers(String method) {
        return Map.of("Content-Type", "application/json", "Accept", "application/json, text/event-stream",
                "MCP-Protocol-Version", "2026-07-28", "Mcp-Method", method);
    }

    private static String request(Object id, String method, String version) {
        String idJson = id instanceof String s ? "\"" + s + "\"" : String.valueOf(id);
        return "{\"jsonrpc\":\"2.0\",\"id\":" + idJson + ",\"method\":\"" + method + "\",\"params\":{\"_meta\":"
                + "{\"io.modelcontextprotocol/protocolVersion\":\"" + version + "\",\"io.modelcontextprotocol/clientCapabilities\":{}}}}";
    }

    @Test
    void claudeCodeCaptureGetsTheAnswersItExpects() throws Exception {
        List<String> lines = Files.readAllLines(CAPTURE);
        assertThat(lines).hasSize(2);
        for (String line : lines) {
            JsonNode captured = Json.STRICT.readTree(line);
            Map<String, String> h = new LinkedHashMap<>();
            captured.get("headers").properties().forEach(e -> {
                if (!SKIP_HEADERS.contains(e.getKey())) {
                    h.put(e.getKey(), e.getValue().asString());
                }
            });
            JsonNode req = captured.get("body");
            JsonNode resp = send(h, req.toString(), 200);

            assertThat(resp.has("error")).as(resp.toString()).isFalse();
            // The id comes back unchanged: 0 stays the number 0, strings stay strings.
            assertThat(resp.get("id")).isEqualTo(req.get("id"));
            JsonNode result = resp.get("result");
            assertThat(result.path("resultType").asString()).isEqualTo("complete");
            assertThat(result.path("ttlMs").asInt()).isEqualTo(30000);
            assertThat(result.path("cacheScope").asString()).isIn("public", "private");
            assertThat(result.path("_meta").path("io.modelcontextprotocol/serverInfo").path("name").asString())
                    .isEqualTo("ki-self-secure");
            if ("server/discover".equals(req.get("method").asString())) {
                assertThat(result.path("supportedVersions").toString()).isEqualTo("[\"2026-07-28\"]");
                assertThat(result.path("capabilities").has("tools")).isTrue();
            } else {
                assertThat(result.path("tools").findValuesAsString("name"))
                        .containsExactly("lookup_customer", "search_customers", "add_note");
                assertThat(result.path("cacheScope").asString()).isEqualTo("private");
            }
        }
    }

    @Test
    void idZeroNegativeAndStringAreNormalRequests() throws Exception {
        for (Object id : new Object[] {0, -5, "abc"}) {
            JsonNode resp = send(headers("server/discover"), request(id, "server/discover", "2026-07-28"), 200);
            assertThat(resp.get("id").toString()).isEqualTo(id instanceof String ? "\"abc\"" : id.toString());
            assertThat(resp.has("result")).isTrue();
        }
    }

    @Test
    void idNullIsInvalidRequest() throws Exception {
        JsonNode resp = send(headers("tools/list"), request(null, "tools/list", "2026-07-28"), 400);
        assertThat(resp.path("error").path("code").asInt()).isEqualTo(-32600);
    }

    @Test
    void pingIsMethodNotFound() throws Exception {
        JsonNode resp = send(headers("ping"), request(7, "ping", "2026-07-28"), 404);
        assertThat(resp.path("error").path("code").asInt()).isEqualTo(-32601);
        assertThat(resp.get("id").asInt()).isEqualTo(7);
    }

    @Test
    void oldProtocolVersionIsUnsupported() throws Exception {
        Map<String, String> h = new LinkedHashMap<>(headers("tools/list"));
        h.put("MCP-Protocol-Version", "2025-11-25");
        JsonNode resp = send(h, request(1, "tools/list", "2025-11-25"), 400);
        assertThat(resp.path("error").path("code").asInt()).isEqualTo(-32022);
    }

    @Test
    void notificationIsAcceptedAndNotForwarded() throws Exception {
        gw.mocks.get("crm").reset(null);
        Map<String, String> h = new LinkedHashMap<>(headers("notifications/cancelled"));
        h.putAll(auth());
        HttpResponse<String> r = gw.post("crm", h,
                "{\"jsonrpc\":\"2.0\",\"method\":\"notifications/cancelled\",\"params\":{}}".getBytes(StandardCharsets.UTF_8));
        assertThat(r.statusCode()).isEqualTo(202);
        assertThat(gw.mocks.get("crm").received()).isEmpty();
    }

    @Test
    void auditChainVerifiesAndDetectsTampering() throws Exception {
        // Produce a few entries, then verify the whole chain written by both test classes' gateways.
        send(Map.of("Content-Type", "application/json", "MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "tools/call",
                "Mcp-Name", "lookup_customer"),
                "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"lookup_customer\","
                        + "\"arguments\":{\"customer_id\":\"K-1001\"},\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\"}}}",
                200);
        AuditVerifier verifier = gw.bean(AuditVerifier.class);
        AuditVerifier.Report before = verifier.verify();
        assertThat(before.errors()).isEmpty();
        assertThat(before.entries()).isGreaterThan(2);

        long seq = GatewayHarness.auditHead();
        try (Connection owner = GatewayHarness.ownerConnection()) {
            // A DB owner rewrites history: the RESULT of the last call becomes a DENY.
            owner.createStatement().executeUpdate("UPDATE audit_entry SET verdict = 'DENY' WHERE seq = " + seq);
            AuditVerifier.Report afterColumn = verifier.verify();
            assertThat(afterColumn.ok()).isFalse();
            assertThat(afterColumn.errors()).anyMatch(e -> e.contains("seq " + seq + ": column verdict"));

            owner.createStatement().executeUpdate("UPDATE audit_entry SET canonical = convert_to(replace(convert_from(canonical, 'UTF8'), "
                    + "'\"ALLOW\"', '\"DENY\"'), 'UTF8') WHERE seq = " + seq);
            assertThat(verifier.verify().errors()).anyMatch(e -> e.contains("seq " + seq + ": entry_hash"));
        }
    }

    @Test
    void upstreamCallCarriesGatewayEnvelopeAndOwnCredential() throws Exception {
        gw.mocks.get("crm").reset(null);
        send(Map.of("Content-Type", "application/json", "MCP-Protocol-Version", "2026-07-28", "Mcp-Method", "tools/call",
                "Mcp-Name", "search_customers"),
                "{\"jsonrpc\":\"2.0\",\"id\":2,\"method\":\"tools/call\",\"params\":{\"name\":\"search_customers\","
                        + "\"arguments\":{\"query\":\"Muster\"},\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"2026-07-28\","
                        + "\"io.modelcontextprotocol/clientCapabilities\":{\"elicitation\":{}}}}}",
                200);
        MockUpstream.Received call = gw.mocks.get("crm").received().stream()
                .filter(r -> "tools/call".equals(r.method())).findFirst().orElseThrow();
        assertThat(call.headers().get("authorization")).containsExactly("Bearer " + gw.upstreamSecrets.get("crm"));
        assertThat(call.headers().get("mcp-name")).containsExactly("search_customers");
        assertThat(call.headers().get("mcp-protocol-version")).containsExactly("2026-07-28");
        ObjectNode meta = (ObjectNode) call.params().get("_meta");
        // The agent's capabilities are not forwarded: the gateway relays no server-to-client requests.
        assertThat(meta.get("io.modelcontextprotocol/clientCapabilities").isEmpty()).isTrue();
        assertThat(meta.get("io.modelcontextprotocol/clientInfo").get("name").asString()).isEqualTo("ki-self-secure");
    }
}
