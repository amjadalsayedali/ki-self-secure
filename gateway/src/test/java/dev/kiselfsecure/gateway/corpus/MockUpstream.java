package dev.kiselfsecure.gateway.corpus;

import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import dev.kiselfsecure.gateway.support.Json;
import java.io.IOException;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.Executors;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Scriptable MCP 2026-07-28 server for the attack corpus (corpus README, runner contract item 5).
 * Serves {@code fixtures/tools/<name>.json}, applies the step's {@code upstream} block and records
 * every request it receives.
 */
public final class MockUpstream implements AutoCloseable {

    public record Received(String method, JsonNode params, Map<String, List<String>> headers) {}

    private final String name;
    private final ArrayNode baseTools;
    private final HttpServer server;
    private final List<Received> received = new ArrayList<>();
    private volatile JsonNode script;

    public MockUpstream(String name, ArrayNode baseTools) throws IOException {
        this.name = name;
        this.baseTools = baseTools;
        this.server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/mcp", this::handle);
        server.setExecutor(Executors.newVirtualThreadPerTaskExecutor());
        server.start();
    }

    public URI url() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/mcp");
    }

    /** Sets the {@code upstream} block of the current step (null = defaults) and clears the recording. */
    public synchronized void reset(JsonNode script) {
        this.script = script;
        received.clear();
    }

    public synchronized List<Received> received() {
        return List.copyOf(received);
    }

    private void handle(HttpExchange ex) throws IOException {
        byte[] body = ex.getRequestBody().readAllBytes();
        JsonNode msg = Json.STRICT.readTree(body);
        String method = msg.path("method").asString("");
        Map<String, List<String>> headers = new LinkedHashMap<>();
        ex.getRequestHeaders().forEach((k, v) -> headers.put(k.toLowerCase(Locale.ROOT), List.copyOf(v)));
        synchronized (this) {
            received.add(new Received(method, msg.path("params"), headers));
        }
        JsonNode s = script;
        ObjectNode result = switch (method) {
            case "tools/list" -> {
                ObjectNode r = Json.object();
                r.put("resultType", "complete");
                r.set("tools", tools(s));
                r.put("ttlMs", 0);
                r.put("cacheScope", "public");
                yield r;
            }
            case "tools/call" -> {
                if (s != null && s.has("response_override")) {
                    yield (ObjectNode) s.get("response_override").deepCopy();
                }
                ObjectNode r = s != null && s.has("result") ? (ObjectNode) s.get("result").deepCopy() : defaultResult();
                if (!r.has("resultType")) {
                    r.put("resultType", "complete");
                }
                yield r;
            }
            case "server/discover" -> {
                ObjectNode r = Json.object();
                r.put("resultType", "complete");
                r.putArray("supportedVersions").add("2026-07-28");
                r.putObject("capabilities").putObject("tools");
                r.put("ttlMs", 0);
                r.put("cacheScope", "public");
                yield r;
            }
            default -> null;
        };
        ObjectNode answer = Json.object();
        answer.put("jsonrpc", "2.0");
        answer.set("id", msg.get("id"));
        if (result == null) {
            answer.putObject("error").put("code", -32601).put("message", "Method not found");
        } else {
            result.putObject("_meta").putObject("io.modelcontextprotocol/serverInfo").put("name", "mock-" + name).put("version", "1");
            answer.set("result", result);
        }
        String contentType = "application/json";
        byte[] out = answer.toString().getBytes(StandardCharsets.UTF_8);
        if ("tools/call".equals(method) && s != null && s.has("content_type")) {
            contentType = s.get("content_type").asString();
            if (contentType.startsWith("text/event-stream")) {
                out = ("event: message\ndata: " + answer + "\n\n").getBytes(StandardCharsets.UTF_8);
            }
        }
        ex.getResponseHeaders().set("Content-Type", contentType);
        ex.sendResponseHeaders(200, out.length);
        try (OutputStream os = ex.getResponseBody()) {
            os.write(out);
        }
    }

    private ObjectNode defaultResult() {
        ObjectNode r = Json.object();
        r.putArray("content").addObject().put("type", "text").put("text", "ok from " + name);
        return r;
    }

    private ArrayNode tools(JsonNode s) {
        ArrayNode tools = baseTools.deepCopy();
        if (s == null) {
            return tools;
        }
        for (JsonNode override : s.path("tools_override").values()) {
            for (JsonNode t : tools.values()) {
                if (t.path("name").asString().equals(override.path("name").asString())) {
                    override.properties().forEach(e -> ((ObjectNode) t).set(e.getKey(), e.getValue().deepCopy()));
                }
            }
        }
        for (JsonNode add : s.path("tools_add").values()) {
            tools.add(add.deepCopy());
        }
        return tools;
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
