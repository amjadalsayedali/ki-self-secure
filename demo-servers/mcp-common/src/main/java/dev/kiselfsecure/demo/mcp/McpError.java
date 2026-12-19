package dev.kiselfsecure.demo.mcp;

import tools.jackson.databind.JsonNode;

/**
 * A request that is answered with a JSON-RPC error. Carries the HTTP status as well, because
 * MCP 2026-07-28 prescribes 400 for header and version errors.
 */
public class McpError extends RuntimeException {

    // JSON-RPC 2.0
    public static final int PARSE_ERROR = -32700;
    public static final int INVALID_REQUEST = -32600;
    public static final int METHOD_NOT_FOUND = -32601;
    public static final int INVALID_PARAMS = -32602;
    // MCP 2026-07-28
    public static final int HEADER_MISMATCH = -32020;
    public static final int UNSUPPORTED_PROTOCOL_VERSION = -32022;

    private final int httpStatus;
    private final int code;
    private final transient JsonNode data;

    public McpError(int httpStatus, int code, String message) {
        this(httpStatus, code, message, null);
    }

    public McpError(int httpStatus, int code, String message, JsonNode data) {
        super(message);
        this.httpStatus = httpStatus;
        this.code = code;
        this.data = data;
    }

    public int httpStatus() {
        return httpStatus;
    }

    public int code() {
        return code;
    }

    public JsonNode data() {
        return data;
    }
}
