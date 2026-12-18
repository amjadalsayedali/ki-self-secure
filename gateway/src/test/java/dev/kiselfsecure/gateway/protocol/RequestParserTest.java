package dev.kiselfsecure.gateway.protocol;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import org.junit.jupiter.api.Test;

class RequestParserTest {

    private static McpRequest parse(String json) {
        return RequestParser.parse(json.getBytes(StandardCharsets.UTF_8));
    }

    @Test
    void idZeroIsANormalRequest() {
        McpRequest r = parse("{\"jsonrpc\":\"2.0\",\"id\":0,\"method\":\"tools/list\"}");
        assertThat(r.isNotification()).isFalse();
        assertThat(r.id().isIntegralNumber()).isTrue();
        assertThat(r.id().intValue()).isZero();
    }

    @Test
    void negativeAndStringIdsAreKept() {
        assertThat(parse("{\"jsonrpc\":\"2.0\",\"id\":-7,\"method\":\"tools/list\"}").id().intValue()).isEqualTo(-7);
        assertThat(parse("{\"jsonrpc\":\"2.0\",\"id\":\"server-discover-probe-1\",\"method\":\"server/discover\"}").id().asString())
                .isEqualTo("server-discover-probe-1");
    }

    @Test
    void missingIdIsANotification() {
        assertThat(parse("{\"jsonrpc\":\"2.0\",\"method\":\"notifications/x\"}").isNotification()).isTrue();
    }

    @Test
    void nullIdIsInvalid() {
        assertThatThrownBy(() -> parse("{\"jsonrpc\":\"2.0\",\"id\":null,\"method\":\"tools/list\"}"))
                .isInstanceOfSatisfying(McpException.class, e -> assertThat(e.code()).isEqualTo(Mcp.INVALID_REQUEST));
    }

    @Test
    void batchIsInvalidRequest() {
        assertThatThrownBy(() -> parse("[{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/list\"}]"))
                .isInstanceOfSatisfying(McpException.class, e -> assertThat(e.code()).isEqualTo(Mcp.INVALID_REQUEST));
    }

    @Test
    void duplicateKeysAreParseErrors() {
        assertThatThrownBy(() -> parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"a\",\"name\":\"b\"}}"))
                .isInstanceOfSatisfying(McpException.class, e -> assertThat(e.code()).isEqualTo(Mcp.PARSE_ERROR));
    }

    @Test
    void pingAndInitializeAreNotSupported() {
        for (String m : new String[] {"ping", "initialize", "resources/read", "subscriptions/listen"}) {
            McpRequest r = parse("{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"" + m + "\"}");
            assertThatThrownBy(() -> RequestParser.requireSupported(r))
                    .isInstanceOfSatisfying(McpException.class, e -> {
                        assertThat(e.code()).isEqualTo(Mcp.METHOD_NOT_FOUND);
                        assertThat(e.httpStatus()).isEqualTo(404);
                    });
        }
    }

    private static final String CALL = "{\"jsonrpc\":\"2.0\",\"id\":1,\"method\":\"tools/call\",\"params\":{\"name\":\"delete_customer\","
            + "\"_meta\":{\"io.modelcontextprotocol/protocolVersion\":\"%s\"}}}";

    private static void validate(String version, Map<String, String> headers) {
        RequestParser.validateHeaders(parse(CALL.formatted(version)), headers::get);
    }

    @Test
    void headersMustMatchBody() {
        assertThatThrownBy(() -> validate("2026-07-28", Map.of("mcp-protocol-version", "2026-07-28",
                "mcp-method", "tools/call", "mcp-name", "lookup_customer")))
                .isInstanceOfSatisfying(McpException.class, e -> assertThat(e.code()).isEqualTo(Mcp.HEADER_MISMATCH));
        assertThatThrownBy(() -> validate("2026-07-28", Map.of("mcp-protocol-version", "2026-07-28",
                "mcp-method", "tools/call", "mcp-name", "=?base64?bG9va3VwX2N1c3RvbWVy?=")))
                .isInstanceOfSatisfying(McpException.class, e -> assertThat(e.code()).isEqualTo(Mcp.HEADER_MISMATCH));
        assertThatThrownBy(() -> validate("2026-07-28", Map.of("mcp-protocol-version", "2026-07-28",
                "mcp-method", "tools/list", "mcp-name", "delete_customer")))
                .isInstanceOfSatisfying(McpException.class, e -> assertThat(e.code()).isEqualTo(Mcp.HEADER_MISMATCH));
        validate("2026-07-28", Map.of("mcp-protocol-version", "2026-07-28", "mcp-method", "tools/call",
                "mcp-name", "=?base64?ZGVsZXRlX2N1c3RvbWVy?="));
    }

    @Test
    void oldVersionIsUnsupported() {
        assertThatThrownBy(() -> validate("2025-11-25", Map.of("mcp-protocol-version", "2025-11-25",
                "mcp-method", "tools/call", "mcp-name", "delete_customer")))
                .isInstanceOfSatisfying(McpException.class, e -> {
                    assertThat(e.code()).isEqualTo(Mcp.UNSUPPORTED_PROTOCOL_VERSION);
                    assertThat(e.data().get("supported").get(0).asString()).isEqualTo("2026-07-28");
                });
    }

    @Test
    void versionHeaderMustMatchMeta() {
        assertThatThrownBy(() -> validate("2026-07-28", Map.of("mcp-protocol-version", "2025-11-25",
                "mcp-method", "tools/call", "mcp-name", "delete_customer")))
                .isInstanceOfSatisfying(McpException.class, e -> assertThat(e.code()).isEqualTo(Mcp.HEADER_MISMATCH));
    }
}
