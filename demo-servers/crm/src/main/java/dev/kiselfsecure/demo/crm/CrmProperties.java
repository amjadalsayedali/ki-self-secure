package dev.kiselfsecure.demo.crm;

import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * CRM-specific switches. Protocol settings (token, origins, paging, capture) are in
 * {@link dev.kiselfsecure.demo.mcp.McpServerProperties}; see application.yml.
 */
@ConfigurationProperties(prefix = "crm")
public record CrmProperties(boolean rugPull, boolean adminEnabled) {}
