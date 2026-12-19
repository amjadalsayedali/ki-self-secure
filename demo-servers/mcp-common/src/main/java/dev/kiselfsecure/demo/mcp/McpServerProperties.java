package dev.kiselfsecure.demo.mcp;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Settings shared by all demo MCP servers. Each server maps its own environment variables onto
 * these keys in its application.yml (e.g. CRM_REQUIRED_TOKEN, MAIL_REQUIRED_TOKEN).
 *
 * @param name          serverInfo name
 * @param version       serverInfo version
 * @param instructions  {@code instructions} of the server/discover result
 * @param requiredToken if set, every request needs "Authorization: Bearer &lt;token&gt;"
 * @param allowedOrigins Origin values that are accepted; any other Origin gets 403
 * @param pageSize      tools/list page size, 0 = no pagination
 * @param captureFile   append every request as a JSON line to this file (credentials masked)
 */
@ConfigurationProperties(prefix = "mcp-server")
public record McpServerProperties(
        String name,
        String version,
        String instructions,
        String requiredToken,
        List<String> allowedOrigins,
        int pageSize,
        String captureFile) {

    public McpServerProperties {
        name = name == null || name.isBlank() ? "demo-server" : name;
        version = version == null || version.isBlank() ? "0.1.0" : version;
        instructions = instructions == null ? "" : instructions;
        allowedOrigins = allowedOrigins == null
                ? List.of()
                : allowedOrigins.stream().filter(s -> !s.isBlank()).toList();
        requiredToken = requiredToken == null ? "" : requiredToken;
        captureFile = captureFile == null ? "" : captureFile;
    }
}
