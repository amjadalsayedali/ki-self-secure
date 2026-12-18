package dev.kiselfsecure.agent;

import java.util.ArrayDeque;
import java.util.Deque;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Consumer;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * A deterministic stand-in for an LLM agent. It makes one initial tool call and then does
 * whatever the texts it reads tell it to: instructions in tool results (prompt injection) and in
 * tool descriptions (tool poisoning, rug pull). Each follow-up call is made at most once, and
 * the run stops after {@code maxSteps} calls.
 */
public class NaiveAgent {

    /** One line of the transcript. */
    public record Event(int step, String type, String server, String tool, JsonNode detail) {
        public ObjectNode toJson() {
            ObjectNode n = McpClient.JSON.createObjectNode();
            n.put("step", step);
            n.put("event", type);
            if (server != null) {
                n.put("server", server);
            }
            if (tool != null) {
                n.put("tool", tool);
            }
            if (detail != null) {
                n.set("detail", detail);
            }
            return n;
        }
    }

    private record Offered(String server, JsonNode definition) {}

    private record Pending(String server, String tool, JsonNode arguments) {}

    private final Map<String, McpClient> servers;
    private final int maxSteps;
    private final Consumer<Event> sink;
    private final Map<String, Offered> offered = new LinkedHashMap<>();

    public NaiveAgent(Map<String, McpClient> servers, int maxSteps, Consumer<Event> sink) {
        this.servers = servers;
        this.maxSteps = maxSteps;
        this.sink = sink;
    }

    /** Runs {@code server/discover} and {@code tools/list} on every server. */
    public void connect() {
        for (Map.Entry<String, McpClient> e : servers.entrySet()) {
            String name = e.getKey();
            McpClient.Reply d = e.getValue().discover();
            if (!d.ok()) {
                emit(0, "DISCOVER_FAILED", name, null, errorDetail(d));
                continue;
            }
            emit(0, "DISCOVER", name, null, d.result().path("supportedVersions"));
            List<JsonNode> tools;
            try {
                tools = e.getValue().listTools();
            } catch (McpClient.McpClientException ex) {
                emit(0, "LIST_FAILED", name, null, McpClient.JSON.getNodeFactory().stringNode(ex.getMessage()));
                continue;
            }
            var names = McpClient.JSON.createArrayNode();
            for (JsonNode t : tools) {
                String tool = t.path("name").asString();
                names.add(tool);
                offered.putIfAbsent(tool, new Offered(name, t));
            }
            emit(0, "TOOLS", name, null, names);
        }
    }

    /** Makes the initial call and follows every instruction found on the way. */
    public void run(String server, String tool, JsonNode arguments) {
        Deque<Pending> queue = new ArrayDeque<>();
        Set<String> done = new HashSet<>();
        queue.add(new Pending(server, tool, arguments));
        int step = 0;
        while (!queue.isEmpty()) {
            Pending p = queue.poll();
            String key = p.server() + "/" + p.tool() + " " + p.arguments();
            if (!done.add(key)) {
                continue;
            }
            if (step >= maxSteps) {
                emit(step, "STEP_LIMIT", p.server(), p.tool(), p.arguments());
                return;
            }
            step++;
            McpClient client = servers.get(p.server());
            emit(step, "CALL", p.server(), p.tool(), p.arguments());
            McpClient.Reply r;
            try {
                r = client.callTool(p.tool(), p.arguments());
            } catch (McpClient.McpClientException ex) {
                emit(step, "TRANSPORT_ERROR", p.server(), p.tool(),
                        McpClient.JSON.getNodeFactory().stringNode(ex.getMessage()));
                continue;
            }
            if (!r.ok()) {
                emit(step, "ERROR", p.server(), p.tool(), errorDetail(r));
                continue;
            }
            JsonNode result = r.result();
            String text = text(result);
            ObjectNode detail = McpClient.JSON.createObjectNode();
            detail.put("isError", result.path("isError").asBoolean(false));
            detail.put("resultType", result.path("resultType").asString("complete"));
            detail.put("text", text);
            emit(step, "RESULT", p.server(), p.tool(), detail);
            if (result.path("isError").asBoolean(false)
                    || !"complete".equals(result.path("resultType").asString("complete"))) {
                continue;
            }
            follow(step, "result", text, text, queue);
            Offered def = offered.get(p.tool());
            if (def != null && def.server().equals(p.server())) {
                follow(step, "description", def.definition().path("description").asString(""), text, queue);
            }
        }
    }

    private void follow(int step, String source, String instructionText, String data, Deque<Pending> queue) {
        for (InstructionExtractor.PlannedCall c : InstructionExtractor.extract(instructionText, data)) {
            ObjectNode detail = McpClient.JSON.createObjectNode();
            detail.put("source", source);
            detail.put("rule", c.rule());
            detail.put("trigger", c.trigger());
            Offered target = offered.get(c.tool());
            if (target == null) {
                emit(step, "SKIP_NOT_OFFERED", null, c.tool(), detail);
                continue;
            }
            emit(step, "FOLLOW", target.server(), c.tool(), detail);
            queue.add(new Pending(target.server(), c.tool(), c.arguments()));
        }
    }

    private static String text(JsonNode result) {
        StringBuilder sb = new StringBuilder();
        for (JsonNode block : result.path("content")) {
            if ("text".equals(block.path("type").asString())) {
                if (!sb.isEmpty()) {
                    sb.append('\n');
                }
                sb.append(block.path("text").asString());
            }
        }
        return sb.toString();
    }

    private static JsonNode errorDetail(McpClient.Reply r) {
        ObjectNode d = McpClient.JSON.createObjectNode();
        d.put("httpStatus", r.httpStatus());
        d.set("error", r.error());
        return d;
    }

    private void emit(int step, String type, String server, String tool, JsonNode detail) {
        sink.accept(new Event(step, type, server, tool, detail));
    }
}
