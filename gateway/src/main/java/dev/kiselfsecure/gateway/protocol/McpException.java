package dev.kiselfsecure.gateway.protocol;

import tools.jackson.databind.JsonNode;

/** A request answered with a JSON-RPC error and a given HTTP status. */
public class McpException extends RuntimeException {

    private final int httpStatus;
    private final int code;
    private final transient JsonNode data;

    public McpException(int httpStatus, int code, String message) {
        this(httpStatus, code, message, null);
    }

    public McpException(int httpStatus, int code, String message, JsonNode data) {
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
