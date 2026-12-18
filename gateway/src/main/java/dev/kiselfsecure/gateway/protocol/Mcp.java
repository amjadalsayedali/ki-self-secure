package dev.kiselfsecure.gateway.protocol;

/** MCP 2026-07-28 constants (ADR-005). */
public final class Mcp {

    public static final String PROTOCOL_VERSION = "2026-07-28";
    public static final String META_PROTOCOL_VERSION = "io.modelcontextprotocol/protocolVersion";
    public static final String META_CLIENT_INFO = "io.modelcontextprotocol/clientInfo";
    public static final String META_CLIENT_CAPABILITIES = "io.modelcontextprotocol/clientCapabilities";
    public static final String META_SERVER_INFO = "io.modelcontextprotocol/serverInfo";

    public static final String SERVER_NAME = "ki-self-secure";
    public static final String SERVER_TITLE = "KI Self-Secure MCP firewall";
    public static final String SERVER_VERSION = "0.1.0";

    /** Our own caching hints (architektur.md §4.2a), independent of the upstream's. */
    public static final int TTL_MS = 30_000;

    // JSON-RPC 2.0
    public static final int PARSE_ERROR = -32700;
    public static final int INVALID_REQUEST = -32600;
    public static final int METHOD_NOT_FOUND = -32601;
    public static final int INVALID_PARAMS = -32602;
    public static final int INTERNAL_ERROR = -32603;
    // MCP 2026-07-28
    public static final int HEADER_MISMATCH = -32020;
    public static final int UNSUPPORTED_PROTOCOL_VERSION = -32022;

    public static final int MAX_BODY_BYTES = 1024 * 1024;

    private Mcp() {}
}
