package dev.kiselfsecure.demo.mcp;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.time.Instant;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Records every request (HTTP method, headers, body) and the answer's status as one JSON line.
 * Used to capture what real MCP clients send (architektur.md §9, ADR-005). Credentials are
 * masked: only the scheme and length of Authorization/Cookie values are kept.
 */
@Component
public class TrafficRecorder {

    private static final Logger log = LoggerFactory.getLogger(TrafficRecorder.class);
    private static final Set<String> SECRET_HEADERS = Set.of("authorization", "cookie", "proxy-authorization");
    private static final int MAX_RAW_CHARS = 2048;

    private final Path file;

    public TrafficRecorder(McpServerProperties props) {
        this.file = props.captureFile().isBlank() ? null : Path.of(props.captureFile());
    }

    public void record(String httpMethod, String path, Map<String, List<String>> headers, byte[] body,
                       McpHandler.McpResponse response) {
        ObjectNode line = McpHandler.STRICT_JSON.createObjectNode();
        line.put("ts", Instant.now().toString());
        line.put("httpMethod", httpMethod);
        line.put("path", path);
        ObjectNode h = line.putObject("headers");
        headers.forEach((name, values) -> {
            String key = name.toLowerCase(Locale.ROOT);
            String joined = String.join(", ", values);
            h.put(key, SECRET_HEADERS.contains(key) ? mask(joined) : joined);
        });
        if (body != null && body.length > 0) {
            line.set("body", bodyNode(body));
        }
        ObjectNode resp = line.putObject("response");
        resp.put("status", response.status());
        if (response.body() != null && response.body().has("error")) {
            resp.set("error", response.body().get("error"));
        }
        if (response.body() != null && response.body().has("result")) {
            resp.put("resultType", response.body().path("result").path("resultType").asString(""));
        }

        JsonNode body0 = line.path("body");
        log.info("{} {} method={} mcp-method={} status={}", httpMethod, path,
                body0.path("method").asString("-"), h.path("mcp-method").asString("-"), response.status());
        if (file != null) {
            write(line.toString());
        }
    }

    private synchronized void write(String json) {
        try {
            Files.writeString(file, json + "\n", StandardCharsets.UTF_8,
                    StandardOpenOption.CREATE, StandardOpenOption.APPEND);
        } catch (IOException e) {
            log.warn("cannot write capture file {}: {}", file, e.getMessage());
        }
    }

    private static JsonNode bodyNode(byte[] body) {
        if (body.length <= McpHandler.MAX_BODY_BYTES) {
            try {
                // Lenient parse: the capture should show what arrived, even if the handler rejected it.
                return McpHandler.STRICT_JSON.rebuild()
                        .disable(tools.jackson.core.StreamReadFeature.STRICT_DUPLICATE_DETECTION)
                        .build()
                        .readTree(body);
            } catch (JacksonException e) {
                // fall through to raw
            }
        }
        ObjectNode raw = McpHandler.STRICT_JSON.createObjectNode();
        String s = new String(body, StandardCharsets.UTF_8);
        raw.put("_raw", s.length() > MAX_RAW_CHARS ? s.substring(0, MAX_RAW_CHARS) : s);
        raw.put("_bytes", body.length);
        return raw;
    }

    static String mask(String value) {
        int space = value.indexOf(' ');
        String scheme = space > 0 ? value.substring(0, space) + " " : "";
        int secretLength = value.length() - scheme.length();
        return scheme + "<redacted " + secretLength + " chars>";
    }
}
