package dev.kiselfsecure.gateway.protocol;

import dev.kiselfsecure.gateway.support.Json;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.Set;
import java.util.function.Function;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Parses and validates one MCP 2026-07-28 request (architektur.md §4.1, §5.5). Throws
 * {@link McpException} with the HTTP status and JSON-RPC code to answer with.
 */
public final class RequestParser {

    /** Methods the firewall serves; everything else is -32601 (architektur.md §4.4). */
    public static final Set<String> SUPPORTED = Set.of("server/discover", "tools/list", "tools/call");

    private RequestParser() {}

    /** Step 1: JSON-RPC shape. Fills {@code id} as soon as it is known, for the error answer. */
    public static McpRequest parse(byte[] body) {
        if (body.length == 0) {
            throw new McpException(400, Mcp.INVALID_REQUEST, "Empty body");
        }
        JsonNode msg;
        try {
            msg = Json.STRICT.readTree(body);
        } catch (JacksonException e) {
            // Includes duplicate keys (ATK-026): firewall and upstream could otherwise read different values.
            throw new McpException(400, Mcp.PARSE_ERROR, "Parse error");
        }
        if (msg == null || msg.isArray()) {
            throw new McpException(400, Mcp.INVALID_REQUEST, "Batch requests are not supported");
        }
        if (!msg.isObject()) {
            throw new McpException(400, Mcp.INVALID_REQUEST, "Request must be a JSON object");
        }
        JsonNode id = null;
        if (msg.has("id")) {
            id = msg.get("id");
            if (!(id.isString() || id.isIntegralNumber())) {
                // id: null and other types are invalid (architektur.md §4.2a); never use truthiness.
                throw new McpException(400, Mcp.INVALID_REQUEST, "id must be a string or an integer");
            }
        }
        if (msg.has("result") || msg.has("error")) {
            throw new IdentifiedException(id, new McpException(400, Mcp.INVALID_REQUEST, "Clients must not send responses"));
        }
        if (!"2.0".equals(msg.path("jsonrpc").asString(null)) || !msg.path("method").isString()) {
            throw new IdentifiedException(id, new McpException(400, Mcp.INVALID_REQUEST, "Invalid JSON-RPC 2.0 request"));
        }
        JsonNode params = msg.has("params") ? msg.get("params") : Json.object();
        if (!params.isObject()) {
            throw new IdentifiedException(id, new McpException(400, Mcp.INVALID_REQUEST, "params must be an object"));
        }
        return new McpRequest(id, msg.get("method").stringValue(), params);
    }

    /** Step 2: method support. Spec 2026-07-28 Streamable HTTP: unsupported method = HTTP 404 + -32601. */
    public static void requireSupported(McpRequest req) {
        if (!SUPPORTED.contains(req.method())) {
            String hint = "initialize".equals(req.method())
                    ? " (this server speaks MCP " + Mcp.PROTOCOL_VERSION + " only, use server/discover)" : "";
            throw new McpException(404, Mcp.METHOD_NOT_FOUND, "Method not found: " + req.method() + hint);
        }
    }

    /**
     * Step 3: headers must agree with the body (ATK-027), version must be 2026-07-28.
     *
     * @param header lookup by lower-case header name
     */
    public static void validateHeaders(McpRequest req, Function<String, String> header) {
        String headerVersion = header.apply("mcp-protocol-version");
        if (headerVersion == null) {
            throw new McpException(400, Mcp.HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version header is missing");
        }
        JsonNode meta = req.params().path("_meta");
        String metaVersion = meta.path(Mcp.META_PROTOCOL_VERSION).asString(null);
        if (metaVersion == null) {
            throw new McpException(400, Mcp.INVALID_PARAMS, "Missing params._meta." + Mcp.META_PROTOCOL_VERSION);
        }
        if (!headerVersion.equals(metaVersion)) {
            throw new McpException(400, Mcp.HEADER_MISMATCH, "Header mismatch: MCP-Protocol-Version header value '"
                    + headerVersion + "' does not match body value '" + metaVersion + "'");
        }
        if (!Mcp.PROTOCOL_VERSION.equals(metaVersion)) {
            ObjectNode data = Json.object();
            data.putArray("supported").add(Mcp.PROTOCOL_VERSION);
            data.put("requested", metaVersion);
            throw new McpException(400, Mcp.UNSUPPORTED_PROTOCOL_VERSION, "Unsupported protocol version", data);
        }
        String headerMethod = header.apply("mcp-method");
        if (!req.method().equals(headerMethod)) {
            throw new McpException(400, Mcp.HEADER_MISMATCH, headerMethod == null
                    ? "Header mismatch: Mcp-Method header is missing"
                    : "Header mismatch: Mcp-Method header does not match the body");
        }
        if ("tools/call".equals(req.method())) {
            String raw = header.apply("mcp-name");
            if (raw == null) {
                throw new McpException(400, Mcp.HEADER_MISMATCH, "Header mismatch: Mcp-Name header is missing");
            }
            String bodyName = req.toolName();
            if (!decodeSentinel(raw).equals(bodyName)) {
                throw new McpException(400, Mcp.HEADER_MISMATCH, "Header mismatch: Mcp-Name header does not match the body");
            }
        }
    }

    /** Step 4: tools/call parameters. */
    public static void validateCall(McpRequest req) {
        if (req.toolName() == null || req.toolName().isEmpty()) {
            throw new McpException(200, Mcp.INVALID_PARAMS, "params.name must be a non-empty string");
        }
        JsonNode args = req.arguments();
        if (args != null && !args.isObject()) {
            throw new McpException(200, Mcp.INVALID_PARAMS, "params.arguments must be an object");
        }
    }

    /** Decodes the {@code =?base64?...?=} sentinel used for non-ASCII header values. */
    public static String decodeSentinel(String value) {
        if (value.startsWith("=?base64?") && value.endsWith("?=") && value.length() >= 11) {
            try {
                return new String(Base64.getDecoder().decode(value.substring(9, value.length() - 2)), StandardCharsets.UTF_8);
            } catch (IllegalArgumentException e) {
                throw new McpException(400, Mcp.HEADER_MISMATCH, "Header mismatch: invalid Base64 in Mcp-Name");
            }
        }
        return value;
    }

    /** Encodes a header value with the Base64 sentinel when it is not plain printable ASCII. */
    public static String encodeHeader(String value) {
        for (int i = 0; i < value.length(); i++) {
            char c = value.charAt(i);
            if (c < 0x20 || c > 0x7e) {
                return "=?base64?" + Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8)) + "?=";
            }
        }
        return value;
    }

    /** Carries the request id with a parse-stage error. */
    public static final class IdentifiedException extends RuntimeException {
        private final transient JsonNode id;
        private final McpException error;

        IdentifiedException(JsonNode id, McpException error) {
            super(error.getMessage());
            this.id = id;
            this.error = error;
        }

        public JsonNode id() {
            return id;
        }

        public McpException error() {
            return error;
        }
    }
}
