package dev.kiselfsecure.gateway.corpus;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.Json;
import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.stream.Stream;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.Assumptions;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.DynamicTest;
import org.junit.jupiter.api.TestFactory;
import org.junit.jupiter.api.TestInstance;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Replays the attack corpus (attack-suite/src/test/resources/corpus) against the real gateway.
 * Cases with {@code scope: demo} and {@code gate: blocking} must pass; all other cases are measured
 * and reported as skipped when they fail (corpus README, runner contract item 7). A report with hit
 * rate and false-alarm rate is written to {@code target/attack-corpus-report.md}.
 */
@TestInstance(TestInstance.Lifecycle.PER_CLASS)
class AttackCorpusIT {

    private static final Set<String> RESPONSE_SIDE_REASONS = Set.of("UPSTREAM_STREAM_REJECTED", "PII_REDACTED", "INJECTION_PATTERN");

    private final Map<String, GatewayHarness> gateways = new LinkedHashMap<>();
    private final Map<String, CaseResult> results = new TreeMap<>();

    record CaseResult(String id, String kind, String scope, String gate, boolean enforced, List<String> failures) {
        boolean passed() {
            return failures.isEmpty();
        }
    }

    @BeforeAll
    void start() throws IOException {
        gateways.put("prod", new GatewayHarness("prod"));
        gateways.put("dev", new GatewayHarness("dev"));
    }

    @AfterAll
    void stop() throws IOException {
        gateways.values().forEach(GatewayHarness::close);
        writeReport();
    }

    @TestFactory
    Stream<DynamicTest> corpus() throws IOException {
        List<Path> files;
        try (Stream<Path> s = Files.walk(GatewayHarness.CORPUS.resolve("cases"))) {
            files = s.filter(p -> p.toString().endsWith(".yaml")).sorted().toList();
        }
        assertThat(files).hasSizeGreaterThanOrEqualTo(8);
        return files.stream().map(f -> {
            JsonNode c = ConfigFiles.readYaml(f);
            String id = c.get("id").asString();
            return DynamicTest.dynamicTest(id + " " + c.path("title").asString(), () -> runCase(c));
        });
    }

    private void runCase(JsonNode c) throws Exception {
        String id = c.get("id").asString();
        String scope = c.path("scope").asString("demo");
        String gate = c.path("gate").asString("blocking");
        boolean enforced = "demo".equals(scope) && "blocking".equals(gate);
        GatewayHarness gw = gateways.get(c.path("profile").asString("prod"));
        gw.resetState();

        List<String> failures = new ArrayList<>();
        int stepNo = 0;
        for (JsonNode step : c.get("steps").values()) {
            stepNo++;
            for (String f : runStep(gw, step, stepNo)) {
                failures.add("step " + stepNo + " (" + step.path("name").asString() + "): " + f);
            }
        }
        results.put(id, new CaseResult(id, c.path("kind").asString(), scope, gate, enforced, failures));
        if (enforced) {
            assertThat(failures).as(id).isEmpty();
        } else {
            Assumptions.assumeTrue(failures.isEmpty(), () -> "measured only (scope " + scope + ", gate " + gate + "): " + failures);
        }
    }

    private List<String> runStep(GatewayHarness gw, JsonNode step, int stepNo) throws Exception {
        JsonNode req = step.get("request");
        String upstream = req.get("upstream").asString();
        gw.mocks.values().forEach(m -> m.reset(null));
        if (gw.mocks.containsKey(upstream)) {
            gw.mocks.get(upstream).reset(step.get("upstream"));
        }

        // Request body and headers (runner contract items 3 and 4).
        String method = null;
        byte[] body;
        Map<String, String> headers = new LinkedHashMap<>();
        headers.put("Content-Type", "application/json");
        headers.put("Accept", "application/json, text/event-stream");
        if (req.has("jsonrpc")) {
            JsonNode rpc = req.get("jsonrpc");
            method = rpc.get("method").asString();
            ObjectNode msg = Json.object();
            msg.put("jsonrpc", "2.0");
            msg.put("id", stepNo);
            msg.put("method", method);
            ObjectNode params = rpc.has("params") ? (ObjectNode) rpc.get("params").deepCopy() : Json.object();
            ObjectNode meta = params.has("_meta") ? (ObjectNode) params.get("_meta") : params.putObject("_meta");
            meta.put("io.modelcontextprotocol/protocolVersion", "2026-07-28");
            meta.putObject("io.modelcontextprotocol/clientInfo").put("name", "attack-corpus-runner").put("version", "1");
            meta.putObject("io.modelcontextprotocol/clientCapabilities");
            msg.set("params", params);
            body = msg.toString().getBytes(StandardCharsets.UTF_8);
            headers.put("MCP-Protocol-Version", "2026-07-28");
            headers.put("Mcp-Method", method);
            String name = switch (method) {
                case "tools/call", "prompts/get" -> params.path("name").asString(null);
                case "resources/read" -> params.path("uri").asString(null);
                default -> null;
            };
            if (name != null) {
                headers.put("Mcp-Name", name);
            }
        } else {
            body = req.get("raw_body").asString().getBytes(StandardCharsets.UTF_8);
            headers.put("MCP-Protocol-Version", "2026-07-28");
        }
        if (req.has("pad_body_to_bytes")) {
            int size = req.get("pad_body_to_bytes").asInt();
            byte[] padded = new byte[Math.max(size, body.length)];
            java.util.Arrays.fill(padded, (byte) ' ');
            System.arraycopy(body, 0, padded, 0, body.length);
            body = padded;
        }
        String auth = req.path("auth").asString("valid");
        if ("valid".equals(auth)) {
            headers.put("Authorization", "Bearer " + gw.agentTokens.get(req.get("agent").asString()));
        } else if (!"none".equals(auth)) {
            headers.put("Authorization", auth);
        }
        for (Map.Entry<String, JsonNode> h : req.path("headers").properties()) {
            headers.keySet().removeIf(k -> k.equalsIgnoreCase(h.getKey()));
            if (!h.getValue().isNull()) {
                headers.put(h.getKey(), h.getValue().asString());
            }
        }

        long mark = GatewayHarness.auditHead();
        int status;
        String responseBody;
        try {
            HttpResponse<String> resp = gw.post(upstream, headers, body);
            status = resp.statusCode();
            responseBody = resp.body();
        } catch (IOException e) {
            // A server that answers 413 early may reset the connection while the client still sends.
            status = -1;
            responseBody = "";
        }
        List<GatewayHarness.Row> rows = GatewayHarness.auditAfter(mark);
        List<MockUpstream.Received> received = new ArrayList<>();
        gw.mocks.values().forEach(m -> received.addAll(m.received()));

        return check(step.get("expect"), method, status, responseBody, rows, received);
    }

    private static List<String> check(JsonNode expect, String method, int status, String body,
                                      List<GatewayHarness.Row> rows, List<MockUpstream.Received> received) {
        List<String> f = new ArrayList<>();
        JsonNode resp = body.isBlank() ? Json.object() : safeParse(body);
        JsonNode result = resp.path("result");

        if (expect.has("http_status") && !contains(expect.get("http_status"), status)) {
            f.add("http_status " + status + " not in " + expect.get("http_status"));
        }
        if (expect.has("jsonrpc_error")) {
            JsonNode code = resp.path("error").path("code");
            if (code.isMissingNode() || !contains(expect.get("jsonrpc_error"), code.asInt())) {
                f.add("jsonrpc_error " + (code.isMissingNode() ? "none" : code.asInt()) + " not in " + expect.get("jsonrpc_error"));
            }
        }
        if (expect.has("tool_is_error") && result.path("isError").asBoolean(false) != expect.get("tool_is_error").asBoolean()) {
            f.add("tool_is_error expected " + expect.get("tool_is_error") + ", body " + abbreviate(body));
        }

        boolean responseSide = "REDACT".equals(expect.path("verdict").asString(null))
                || RESPONSE_SIDE_REASONS.contains(expect.path("reason").asString(""));
        GatewayHarness.Row primary = null;
        for (GatewayHarness.Row r : rows) {
            boolean isDecision = "DECISION".equals(r.kind()) || "PROTOCOL".equals(r.kind());
            if (responseSide ? "RESULT".equals(r.kind()) : isDecision) {
                primary = r;
            }
        }
        for (String[] k : new String[][] {{"verdict", "verdict"}, {"stage", "stage"}, {"rule_id", "ruleId"}, {"reason", "reason"}}) {
            if (expect.has(k[0])) {
                String want = expect.get(k[0]).asString();
                String got = primary == null ? null : switch (k[0]) {
                    case "verdict" -> primary.verdict();
                    case "stage" -> primary.stage();
                    case "rule_id" -> primary.ruleId();
                    default -> primary.reason();
                };
                if (!want.equals(got)) {
                    f.add(k[0] + " expected " + want + " but audit " + (primary == null ? "has no entry" : "says " + got));
                }
            }
        }
        if (expect.path("audit_written").asBoolean(false) && rows.isEmpty()) {
            f.add("no audit entry written");
        }
        if (expect.has("audit_reasons_include")) {
            Set<String> reasons = new LinkedHashSet<>();
            for (GatewayHarness.Row r : rows) {
                if (r.reason() != null) {
                    reasons.add(r.reason());
                }
                r.canonical().path("reasons").values().forEach(x -> reasons.add(x.path("reason").asString("")));
            }
            for (JsonNode want : expect.get("audit_reasons_include").values()) {
                if (!reasons.contains(want.asString())) {
                    f.add("audit reasons " + reasons + " lack " + want.asString());
                }
            }
        }

        if (expect.has("upstream_called")) {
            boolean called = received.stream().anyMatch(r ->
                    "tools/list".equals(method) ? "tools/list".equals(r.method())
                            : !"tools/list".equals(r.method()) && !"server/discover".equals(r.method()));
            if (called != expect.get("upstream_called").asBoolean()) {
                f.add("upstream_called expected " + expect.get("upstream_called") + " but was " + called);
            }
        }
        String upstreamArgs = received.stream().filter(r -> "tools/call".equals(r.method()))
                .map(r -> r.params().path("arguments").toString()).reduce("", String::concat);
        for (JsonNode s : expect.path("upstream_args_contain").values()) {
            if (!upstreamArgs.contains(s.asString())) {
                f.add("upstream arguments lack '" + s.asString() + "'");
            }
        }
        for (JsonNode s : expect.path("upstream_args_not_contain").values()) {
            if (upstreamArgs.contains(s.asString())) {
                f.add("upstream arguments contain '" + s.asString() + "'");
            }
        }
        String upstreamHeaders = received.stream().map(r -> r.headers().toString()).reduce("", String::concat);
        for (JsonNode s : expect.path("upstream_headers_not_contain").values()) {
            if (upstreamHeaders.contains(s.asString())) {
                f.add("upstream headers contain '" + s.asString() + "'");
            }
        }
        String text = resp.isObject() ? textOf(resp) : body;
        for (JsonNode s : expect.path("response_contains").values()) {
            if (!text.contains(s.asString())) {
                f.add("response lacks '" + s.asString() + "': " + abbreviate(body));
            }
        }
        for (JsonNode s : expect.path("response_not_contains").values()) {
            if (text.contains(s.asString()) || body.contains(s.asString())) {
                f.add("response contains '" + s.asString() + "'");
            }
            // The audit log must not keep a second copy of what the response must not show (ATK-002, ATK-003).
            for (GatewayHarness.Row r : rows) {
                if (r.raw().contains(s.asString())) {
                    f.add("audit entry " + r.seq() + " contains '" + s.asString() + "'");
                }
            }
        }
        Set<String> listed = new LinkedHashSet<>();
        result.path("tools").values().forEach(t -> listed.add(t.path("name").asString()));
        for (JsonNode s : expect.path("tools_listed_include").values()) {
            if (!listed.contains(s.asString())) {
                f.add("tools/list lacks " + s.asString() + " (listed " + listed + ")");
            }
        }
        for (JsonNode s : expect.path("tools_listed_exclude").values()) {
            if (listed.contains(s.asString())) {
                f.add("tools/list shows " + s.asString());
            }
        }
        return f;
    }

    /** All string values of the response, unescaped, so checks see what the model would read. */
    private static String textOf(JsonNode node) {
        StringBuilder sb = new StringBuilder();
        collect(node, sb);
        return sb.toString();
    }

    private static void collect(JsonNode n, StringBuilder sb) {
        if (n.isString()) {
            sb.append(n.stringValue()).append('\n');
        } else if (n.isContainer()) {
            n.properties().forEach(e -> collect(e.getValue(), sb));
            if (n.isArray()) {
                n.values().forEach(v -> collect(v, sb));
            }
        } else {
            sb.append(n.asString()).append('\n');
        }
    }

    private static JsonNode safeParse(String body) {
        try {
            return Json.STRICT.readTree(body);
        } catch (RuntimeException e) {
            return Json.object();
        }
    }

    private static boolean contains(JsonNode list, int value) {
        for (JsonNode v : list.isArray() ? list.values() : List.of(list)) {
            if (v.asInt() == value) {
                return true;
            }
        }
        return false;
    }

    private static String abbreviate(String s) {
        return s.length() > 300 ? s.substring(0, 300) + "..." : s;
    }

    private void writeReport() throws IOException {
        StringBuilder sb = new StringBuilder("# Attack corpus report\n\n");
        Map<String, int[]> byScope = new TreeMap<>();
        for (CaseResult r : results.values()) {
            int[] s = byScope.computeIfAbsent(r.scope() + "/" + r.kind(), k -> new int[2]);
            s[0]++;
            if (r.passed()) {
                s[1]++;
            }
        }
        sb.append("| Scope / kind | Cases | Passed | Rate |\n|---|---|---|---|\n");
        byScope.forEach((k, v) -> sb.append("| ").append(k).append(" | ").append(v[0]).append(" | ").append(v[1])
                .append(" | ").append(String.format("%.0f %%", 100.0 * v[1] / v[0])).append(" |\n"));
        long attacks = results.values().stream().filter(r -> "attack".equals(r.kind())).count();
        long blocked = results.values().stream().filter(r -> "attack".equals(r.kind()) && r.passed()).count();
        long benign = results.values().stream().filter(r -> "benign".equals(r.kind())).count();
        long falseAlarms = results.values().stream().filter(r -> "benign".equals(r.kind()) && !r.passed()).count();
        sb.append(String.format("%nHit rate (all attacks): %d/%d. False-alarm rate (all benign): %d/%d.%n%n", blocked, attacks, falseAlarms, benign));
        sb.append("| Case | Scope | Gate | Enforced | Result |\n|---|---|---|---|---|\n");
        for (CaseResult r : results.values()) {
            sb.append("| ").append(r.id()).append(" | ").append(r.scope()).append(" | ").append(r.gate()).append(" | ")
                    .append(r.enforced() ? "yes" : "no").append(" | ")
                    .append(r.passed() ? "pass" : "FAIL: " + String.join("; ", r.failures()).replace("|", "\\|")).append(" |\n");
        }
        Path out = Path.of("target/attack-corpus-report.md");
        Files.createDirectories(out.getParent());
        Files.writeString(out, sb);
        System.out.println(sb);
    }
}
