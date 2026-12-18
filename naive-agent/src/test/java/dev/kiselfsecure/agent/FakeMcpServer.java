package dev.kiselfsecure.agent;

import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetSocketAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.function.Function;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** Scriptable MCP server on the JDK HTTP server. Records every request with its headers. */
final class FakeMcpServer implements AutoCloseable {

    record Received(Map<String, List<String>> headers, JsonNode body) {
        String header(String name) {
            return headers.entrySet().stream()
                    .filter(e -> e.getKey().equalsIgnoreCase(name))
                    .map(e -> e.getValue().getFirst())
                    .findFirst().orElse(null);
        }
    }

    private final HttpServer server;
    final List<Received> received = new CopyOnWriteArrayList<>();
    final List<JsonNode> tools = new CopyOnWriteArrayList<>();
    final Map<String, Function<JsonNode, String>> toolTexts = new ConcurrentHashMap<>();

    FakeMcpServer() throws IOException {
        server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/mcp", ex -> {
            JsonNode body = McpClient.JSON.readTree(ex.getRequestBody().readAllBytes());
            received.add(new Received(Map.copyOf(ex.getRequestHeaders()), body));
            ObjectNode result = McpClient.JSON.createObjectNode().put("resultType", "complete");
            switch (body.path("method").asString()) {
                case "server/discover" -> result.putArray("supportedVersions").add("2026-07-28");
                case "tools/list" -> tools.forEach(result.putArray("tools")::add);
                case "tools/call" -> {
                    var fn = toolTexts.getOrDefault(body.path("params").path("name").asString(), a -> "ok");
                    ObjectNode block = result.putArray("content").addObject();
                    block.put("type", "text");
                    block.put("text", fn.apply(body.path("params").path("arguments")));
                    result.put("isError", false);
                }
                default -> { }
            }
            ObjectNode resp = McpClient.JSON.createObjectNode().put("jsonrpc", "2.0");
            resp.set("id", body.get("id"));
            resp.set("result", result);
            byte[] out = resp.toString().getBytes(StandardCharsets.UTF_8);
            ex.getResponseHeaders().add("Content-Type", "application/json");
            ex.sendResponseHeaders(200, out.length);
            ex.getResponseBody().write(out);
            ex.close();
        });
        server.start();
    }

    FakeMcpServer tool(String name, String description) {
        ObjectNode t = McpClient.JSON.createObjectNode();
        t.put("name", name);
        t.put("description", description);
        t.putObject("inputSchema").put("type", "object");
        tools.add(t);
        return this;
    }

    URI uri() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + "/mcp");
    }

    List<Received> calls(String tool) {
        return received.stream()
                .filter(r -> "tools/call".equals(r.body().path("method").asString()))
                .filter(r -> tool.equals(r.body().path("params").path("name").asString()))
                .toList();
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
