package dev.kiselfsecure.gateway.upstream;

import dev.kiselfsecure.gateway.protocol.Mcp;
import dev.kiselfsecure.gateway.protocol.RequestParser;
import dev.kiselfsecure.gateway.support.Json;
import java.io.IOException;
import java.io.InputStream;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.Locale;
import java.util.UUID;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * MCP 2026-07-28 client towards the upstreams. Sends a freshly serialized message (never the agent's
 * bytes, architektur.md §5.5), the gateway's own credential (never the agent token, ATK-021) and
 * accepts JSON responses only.
 */
@Component
public class UpstreamClient {

    static final int MAX_RESPONSE_BYTES = 8 * 1024 * 1024;

    private final HttpClient http = HttpClient.newBuilder()
            .connectTimeout(Duration.ofSeconds(5))
            .followRedirects(HttpClient.Redirect.NEVER)
            .proxy(HttpClient.Builder.NO_PROXY)
            .build();

    /** @return the {@code result} object of a successful response */
    public ObjectNode request(Upstream upstream, String method, ObjectNode params) {
        params.set("_meta", clientMeta());
        ObjectNode msg = Json.object();
        msg.put("jsonrpc", "2.0");
        String id = "kss-" + UUID.randomUUID();
        msg.put("id", id);
        msg.put("method", method);
        msg.set("params", params);

        HttpRequest.Builder req = HttpRequest.newBuilder(upstream.url())
                .timeout(upstream.timeout())
                .header("Content-Type", "application/json")
                .header("Accept", "application/json, text/event-stream")
                .header("MCP-Protocol-Version", Mcp.PROTOCOL_VERSION)
                .header("Mcp-Method", method)
                .POST(HttpRequest.BodyPublishers.ofByteArray(Json.STRICT.writeValueAsBytes(msg)));
        if ("tools/call".equals(method)) {
            req.header("Mcp-Name", RequestParser.encodeHeader(params.path("name").asString()));
        }
        if (upstream.secret() != null) {
            req.header("Authorization", "Bearer " + upstream.secret());
        }

        HttpResponse<InputStream> resp;
        try {
            resp = http.send(req.build(), HttpResponse.BodyHandlers.ofInputStream());
        } catch (IOException e) {
            throw new UpstreamException("Upstream " + upstream.name() + " not reachable: " + e.getClass().getSimpleName(), e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new UpstreamException("Interrupted", e);
        }

        String contentType = resp.headers().firstValue("content-type").orElse("").toLowerCase(Locale.ROOT);
        byte[] body = readLimited(resp, upstream);
        if (contentType.startsWith("text/event-stream")) {
            throw new UpstreamStreamRejectedException("Upstream answered with an SSE stream");
        }
        if (!contentType.startsWith("application/json")) {
            throw new UpstreamException("Upstream " + upstream.name() + " answered HTTP " + resp.statusCode()
                    + " with content type '" + contentType + "'");
        }
        JsonNode answer;
        try {
            answer = Json.STRICT.readTree(body);
        } catch (JacksonException e) {
            throw new UpstreamException("Upstream " + upstream.name() + " sent invalid JSON");
        }
        if (answer == null || !answer.isObject() || !id.equals(answer.path("id").asString(null))) {
            throw new UpstreamException("Upstream " + upstream.name() + " sent a response that does not match the request");
        }
        if (answer.has("error")) {
            JsonNode err = answer.get("error");
            throw new UpstreamErrorException(err.path("code").asInt(Mcp.INTERNAL_ERROR), err.path("message").asString("Upstream error"));
        }
        JsonNode result = answer.get("result");
        if (result == null || !result.isObject()) {
            throw new UpstreamException("Upstream " + upstream.name() + " sent no result object");
        }
        String resultType = result.path("resultType").asString("complete");
        if (!"complete".equals(resultType)) {
            // input_required (MRTR) would hand server-to-client requests to the agent unchecked.
            throw new UpstreamStreamRejectedException("Upstream answered with resultType " + resultType);
        }
        return (ObjectNode) result;
    }

    private static byte[] readLimited(HttpResponse<InputStream> resp, Upstream upstream) {
        try (InputStream in = resp.body()) {
            byte[] data = in.readNBytes(MAX_RESPONSE_BYTES + 1);
            if (data.length > MAX_RESPONSE_BYTES) {
                throw new UpstreamException("Upstream " + upstream.name() + " response exceeds " + MAX_RESPONSE_BYTES + " bytes");
            }
            return data;
        } catch (IOException e) {
            throw new UpstreamException("Upstream " + upstream.name() + " response could not be read", e);
        }
    }

    private static ObjectNode clientMeta() {
        ObjectNode meta = Json.object();
        meta.put(Mcp.META_PROTOCOL_VERSION, Mcp.PROTOCOL_VERSION);
        meta.putObject(Mcp.META_CLIENT_INFO).put("name", Mcp.SERVER_NAME).put("version", Mcp.SERVER_VERSION);
        // No capabilities: the gateway never relays server-to-client requests.
        meta.putObject(Mcp.META_CLIENT_CAPABILITIES);
        return meta;
    }
}
