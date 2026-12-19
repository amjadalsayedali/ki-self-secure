package dev.kiselfsecure.demo.mcp;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import org.junit.jupiter.api.Test;

class ToolSupportTest {

    private static final tools.jackson.databind.JsonNode SCHEMA = McpTestClient.JSON.readTree("""
            {"type":"object","properties":{"q":{"type":"string","maxLength":3,"pattern":"^[a-z]+$"}},
             "required":["q"],"additionalProperties":false}""");

    @Test
    void validateChecksTheSchemaSubset() {
        assertThat(ToolSupport.validate(SCHEMA, json("{\"q\":\"abc\"}"))).isEmpty();
        assertThat(ToolSupport.validate(SCHEMA, json("{}"))).hasValueSatisfying(m -> assertThat(m).contains("missing"));
        assertThat(ToolSupport.validate(SCHEMA, json("{\"q\":\"abcd\"}"))).hasValueSatisfying(m -> assertThat(m).contains("too long"));
        assertThat(ToolSupport.validate(SCHEMA, json("{\"q\":\"AB\"}"))).hasValueSatisfying(m -> assertThat(m).contains("does not match"));
        assertThat(ToolSupport.validate(SCHEMA, json("{\"q\":1}"))).hasValueSatisfying(m -> assertThat(m).contains("must be a string"));
        assertThat(ToolSupport.validate(SCHEMA, json("[]"))).isPresent();
    }

    @Test
    void validateChecksIntegers() {
        var schema = json("{\"type\":\"object\",\"properties\":{\"n\":{\"type\":\"integer\",\"minimum\":1,\"maximum\":50}}}");
        assertThat(ToolSupport.validate(schema, json("{\"n\":5}"))).isEmpty();
        assertThat(ToolSupport.validate(schema, json("{\"n\":0}"))).hasValueSatisfying(m -> assertThat(m).contains(">= 1"));
        assertThat(ToolSupport.validate(schema, json("{\"n\":51}"))).hasValueSatisfying(m -> assertThat(m).contains("<= 50"));
        assertThat(ToolSupport.validate(schema, json("{\"n\":\"5\"}"))).hasValueSatisfying(m -> assertThat(m).contains("integer"));
        assertThat(ToolSupport.validate(schema, json("{\"n\":1.5}"))).hasValueSatisfying(m -> assertThat(m).contains("integer"));
    }

    @Test
    void sentinelDecoding() {
        assertThat(McpHandler.decodeSentinel("plain")).isEqualTo("plain");
        assertThat(McpHandler.decodeSentinel("=?base64?SGVsbG8sIOS4lueVjA==?=")).isEqualTo("Hello, 世界");
        assertThatThrownBy(() -> McpHandler.decodeSentinel("=?base64?***?=")).isInstanceOf(McpError.class);
    }

    @Test
    void maskKeepsSchemeAndLengthOnly() {
        assertThat(TrafficRecorder.mask("Bearer abcdef")).isEqualTo("Bearer <redacted 6 chars>");
        assertThat(TrafficRecorder.mask("secret")).isEqualTo("<redacted 6 chars>");
    }

    private static tools.jackson.databind.JsonNode json(String s) {
        return McpTestClient.JSON.readTree(s);
    }
}
