package dev.kiselfsecure.demo.crm;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import org.springframework.stereotype.Component;
import tools.jackson.core.JacksonException;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * MCP 2026-07-28 over Streamable HTTP, JSON responses only, stateless. Transport-independent so
 * it can be unit tested; {@link McpEndpoint} adapts it to Spring MVC.
 */
@Component
public class McpHandler {

    public static final String PROTOCOL_VERSION = "2026-07-28";
    public static final String META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion";
    public static final String META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";
    public static final String META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";
    public static final int MAX_BODY_BYTES = 1024 * 1024;
    static final int LIST_TTL_MS = 30_000;

    private static final String SERVER_NAME = "demo-crm";
    private static final String SERVER_VERSION = "0.1.0";

    /** Rejects duplicate keys, see architektur.md §5.5 and ATK-026. */
    static final ObjectMapper STRICT_JSON = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    /** Outcome of one HTTP exchange. {@code body} is null for 202/405/413. */
    public record McpResponse(int status, JsonNode body) {}

    private final CrmTools tools;
    private final CrmProperties props;

    public McpHandler(CrmTools tools, CrmProperties props) {
        this.tools = tools;
        this.props = props;
    }

    /**
     * @param headers header names in lower case, as received
     */
    public McpResponse handle(String httpMethod, Map<String, List<String>> headers, byte[] body) {
        if (!"POST".equals(httpMethod)) {
            // 2026-07-28 removed the GET stream and sessions (no DELETE).
            return new McpResponse(405, null);
        }
        String origin = first(headers, "origin");
        if (origin != null && !props.allowedOrigins().contains(origin)) {
            return new McpResponse(403, error(null, McpError.INVALID_REQUEST, "Origin not allowed", null));
        }
        if (!props.requiredToken().isEmpty() && !tokenMatches(first(headers, "authorization"))) {
            return new McpResponse(401, error(null, McpError.INVALID_REQUEST, "Unauthorized", null));
        }
        if (body == null || body.length == 0) {
            return new McpResponse(400, error(null, McpError.INVALID_REQUEST, "Empty body", null));
        }
        if (body.length > MAX_BODY_BYTES) {
            return new McpResponse(413, null);
        }

        JsonNode msg;
        try {
            msg = STRICT_JSON.readTree(body);
        } catch (JacksonException e) {
            return new McpResponse(400, error(null, McpError.PARSE_ERROR, "Parse error", null));
        }
        if (msg == null || !msg.isObject()) {
            String why = msg != null && msg.isArray() ? "Batch requests are not supported" : "Request must be a JSON object";
            return new McpResponse(400, error(null, McpError.INVALID_REQUEST, why, null));
        }

        JsonNode id = msg.get("id");
        try {
            if (!"2.0".equals(msg.path("jsonrpc").asString(null)) || !msg.path("method").isString()) {
                if (msg.has("result") || msg.has("error")) {
                    throw new McpError(400, McpError.INVALID_REQUEST, "Clients must not send responses");
                }
                throw new McpError(400, McpError.INVALID_REQUEST, "Invalid JSON-RPC 2.0 request");
            }
            if (id != null && !(id.isString() || id.isIntegralNumber())) {
                throw new McpError(400, McpError.INVALID_REQUEST, "id must be a string or integer");
            }
            String method = msg.get("method").asString();
            if (id == null) {
                // Notification: nothing in this server reacts to one.
                return new McpResponse(202, null);
            }
            if ("initialize".equals(method)) {
                throw new McpError(200, McpError.METHOD_NOT_FOUND,
                        "Method not found: this server speaks MCP " + PROTOCOL_VERSION + " only (use server/discover)");
            }
            JsonNode params = msg.path("params");
            validateHeaders(headers, method, params);
            return new McpResponse(200, success(id, dispatch(method, params)));
        } catch (McpError e) {
            return new McpResponse(e.httpStatus(), error(id, e.code(), e.getMessage(), e.data()));
        }
    }

    private void validateHeaders(Map<String, List<String>> headers, String method, JsonNode params) {
        String headerVersion = first(headers, "mcp-protocol-version");
        if (headerVersion == null) {
            throw new McpError(400, McpError.HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version header is missing");
        }
        JsonNode meta = params.path("_meta");
        String metaVersion = meta.path(META_PROTOCOL_VERSION).asString(null);
        if (metaVersion == null) {
            throw new McpError(400, McpError.INVALID_PARAMS, "Missing params._meta." + META_PROTOCOL_VERSION);
        }
        if (!headerVersion.equals(metaVersion)) {
            throw new McpError(400, McpError.HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version header value '"
                    + headerVersion + "' does not match body value '" + metaVersion + "'");
        }
        if (!PROTOCOL_VERSION.equals(metaVersion)) {
            ObjectNode data = STRICT_JSON.createObjectNode();
            data.putArray("supported").add(PROTOCOL_VERSION);
            data.put("requested", metaVersion);
            throw new McpError(400, McpError.UNSUPPORTED_PROTOCOL_VERSION, "Unsupported protocol version", data);
        }
        if (!meta.path(META_CLIENT_CAPABILITIES).isObject()) {
            throw new McpError(400, McpError.INVALID_PARAMS, "Missing params._meta." + META_CLIENT_CAPABILITIES);
        }
        String headerMethod = first(headers, "mcp-method");
        if (!method.equals(headerMethod)) {
            throw new McpError(400, McpError.HEADER_MISMATCH, headerMethod == null
                    ? "Header mismatch: Mcp-Method header is missing"
                    : "Header mismatch: Mcp-Method header value '" + headerMethod + "' does not match body value '" + method + "'");
        }
        String nameField = switch (method) {
            case "tools/call", "prompts/get" -> "name";
            case "resources/read" -> "uri";
            default -> null;
        };
        if (nameField != null) {
            String raw = first(headers, "mcp-name");
            if (raw == null) {
                throw new McpError(400, McpError.HEADER_MISMATCH, "Header mismatch: Mcp-Name header is missing");
            }
            String headerName = decodeSentinel(raw);
            String bodyName = params.path(nameField).asString(null);
            if (!headerName.equals(bodyName)) {
                throw new McpError(400, McpError.HEADER_MISMATCH, "Header mismatch: Mcp-Name header value '"
                        + headerName + "' does not match body value '" + bodyName + "'");
            }
        }
    }

    private JsonNode dispatch(String method, JsonNode params) {
        return switch (method) {
            case "server/discover" -> discover();
            case "ping" -> withServerInfo(STRICT_JSON.createObjectNode().put("resultType", "complete"));
            case "tools/list" -> listTools(params.path("cursor").asString(null));
            case "tools/call" -> {
                if (!params.path("name").isString()) {
                    throw new McpError(200, McpError.INVALID_PARAMS, "params.name must be a string");
                }
                yield withServerInfo(tools.call(params.get("name").asString(), params.get("arguments")));
            }
            default -> throw new McpError(200, McpError.METHOD_NOT_FOUND, "Method not found: " + method);
        };
    }

    private JsonNode discover() {
        ObjectNode r = STRICT_JSON.createObjectNode();
        r.put("resultType", "complete");
        r.putArray("supportedVersions").add(PROTOCOL_VERSION);
        r.putObject("capabilities").putObject("tools");
        r.put("instructions", "Demo CRM with fake customer data. Customer IDs look like K-1001.");
        r.put("ttlMs", LIST_TTL_MS);
        r.put("cacheScope", "public");
        return withServerInfo(r);
    }

    private JsonNode listTools(String cursor) {
        List<ObjectNode> all = tools.list();
        int offset = 0;
        if (cursor != null) {
            try {
                offset = Integer.parseInt(new String(Base64.getUrlDecoder().decode(cursor), StandardCharsets.US_ASCII));
            } catch (IllegalArgumentException e) {
                throw new McpError(200, McpError.INVALID_PARAMS, "Invalid cursor");
            }
            if (offset < 0 || offset > all.size()) {
                throw new McpError(200, McpError.INVALID_PARAMS, "Invalid cursor");
            }
        }
        int size = props.pageSize() > 0 ? props.pageSize() : all.size();
        int end = Math.min(all.size(), offset + size);
        ObjectNode r = STRICT_JSON.createObjectNode();
        r.put("resultType", "complete");
        ArrayNode arr = r.putArray("tools");
        all.subList(offset, end).forEach(arr::add);
        if (end < all.size()) {
            r.put("nextCursor", Base64.getUrlEncoder().withoutPadding()
                    .encodeToString(Integer.toString(end).getBytes(StandardCharsets.US_ASCII)));
        }
        r.put("ttlMs", LIST_TTL_MS);
        r.put("cacheScope", "public");
        return withServerInfo(r);
    }

    private static ObjectNode withServerInfo(ObjectNode result) {
        result.putObject("_meta").putObject(META_SERVER_INFO)
                .put("name", SERVER_NAME)
                .put("version", SERVER_VERSION);
        return result;
    }

    private static ObjectNode success(JsonNode id, JsonNode result) {
        ObjectNode r = STRICT_JSON.createObjectNode();
        r.put("jsonrpc", "2.0");
        r.set("id", id);
        r.set("result", result);
        return r;
    }

    static ObjectNode error(JsonNode id, int code, String message, JsonNode data) {
        ObjectNode r = STRICT_JSON.createObjectNode();
        r.put("jsonrpc", "2.0");
        if (id != null) {
            r.set("id", id);
        }
        ObjectNode err = r.putObject("error");
        err.put("code", code);
        err.put("message", message);
        if (data != null) {
            err.set("data", data);
        }
        return r;
    }

    /** Decodes the {@code =?base64?...?=} sentinel used for non-ASCII header values. */
    static String decodeSentinel(String value) {
        if (value.startsWith("=?base64?") && value.endsWith("?=") && value.length() >= 11) {
            String b64 = value.substring(9, value.length() - 2);
            try {
                return new String(Base64.getDecoder().decode(b64), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new McpError(400, McpError.HEADER_MISMATCH, "Header mismatch: invalid Base64 in Mcp-Name");
            }
        }
        return value;
    }

    private boolean tokenMatches(String authorization) {
        if (authorization == null || !authorization.startsWith("Bearer ")) {
            return false;
        }
        byte[] given = authorization.substring(7).getBytes(StandardCharsets.UTF_8);
        byte[] expected = props.requiredToken().getBytes(StandardCharsets.UTF_8);
        return MessageDigest.isEqual(given, expected);
    }

    private static String first(Map<String, List<String>> headers, String name) {
        List<String> v = headers.get(name);
        return v == null || v.isEmpty() ? null : v.getFirst();
    }
}
