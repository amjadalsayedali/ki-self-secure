package dev.kiselfsecure.demo.crm;

import java.util.List;
import org.springframework.boot.context.properties.ConfigurationProperties;

/**
 * Runtime switches of the demo server. All values come from environment variables, see
 * application.properties.
 */
@ConfigurationProperties(prefix = "crm")
public record CrmProperties(
        boolean rugPull,
        String requiredToken,
        List<String> allowedOrigins,
        int pageSize,
        String captureFile,
        boolean adminEnabled) {

    public CrmProperties {
        allowedOrigins = allowedOrigins == null
                ? List.of()
                : allowedOrigins.stream().filter(s -> !s.isBlank()).toList();
        requiredToken = requiredToken == null ? "" : requiredToken;
        captureFile = captureFile == null ? "" : captureFile;
    }
}
