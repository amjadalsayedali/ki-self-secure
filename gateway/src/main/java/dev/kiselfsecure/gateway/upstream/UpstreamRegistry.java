package dev.kiselfsecure.gateway.upstream;

import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import java.net.URI;
import java.time.Duration;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.core.env.Environment;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/** Loads {@code upstreams.yaml} (architektur.md §5.3). */
@Component
public class UpstreamRegistry {

    private static final Duration MAX_TIMEOUT = Duration.ofSeconds(30);

    private final Map<String, Upstream> upstreams;

    public UpstreamRegistry(ConfigFiles config, Environment env) {
        this.upstreams = load(config.readYaml("upstreams.yaml"), env);
    }

    public Optional<Upstream> find(String name) {
        return Optional.ofNullable(upstreams.get(name));
    }

    public Set<String> names() {
        return upstreams.keySet();
    }

    static Map<String, Upstream> load(JsonNode root, Environment env) {
        ConfigFiles.requireKeys(root, "upstreams.yaml", Set.of("upstreams"));
        if (!root.path("upstreams").isArray()) {
            throw new InvalidConfigException("upstreams.yaml: 'upstreams' must be a list");
        }
        Map<String, Upstream> result = new LinkedHashMap<>();
        for (JsonNode u : root.get("upstreams").values()) {
            ConfigFiles.requireKeys(u, "upstreams.yaml entry", Set.of("name", "url", "timeout", "auth"));
            String name = ConfigFiles.requiredString(u, "name", "upstreams.yaml entry");
            String where = "upstreams.yaml '" + name + "'";
            if (!name.matches("[a-z0-9][a-z0-9-]{0,62}")) {
                throw new InvalidConfigException(where + ": name must match [a-z0-9][a-z0-9-]*");
            }
            URI url;
            try {
                url = URI.create(ConfigFiles.requiredString(u, "url", where));
            } catch (IllegalArgumentException e) {
                throw new InvalidConfigException(where + ": invalid url");
            }
            if (!"http".equals(url.getScheme()) && !"https".equals(url.getScheme())) {
                throw new InvalidConfigException(where + ": url must be http or https");
            }
            Duration timeout = u.has("timeout") ? parseDuration(u.get("timeout").asString(), where) : MAX_TIMEOUT;
            if (timeout.isNegative() || timeout.isZero() || timeout.compareTo(MAX_TIMEOUT) > 0) {
                throw new InvalidConfigException(where + ": timeout must be between 1ms and 30s");
            }
            String secret = null;
            if (u.has("auth")) {
                JsonNode auth = u.get("auth");
                ConfigFiles.requireKeys(auth, where + " auth", Set.of("secretEnv"));
                String var = ConfigFiles.requiredString(auth, "secretEnv", where + " auth");
                secret = env.getProperty(var);
                if (secret == null || secret.isBlank()) {
                    throw new InvalidConfigException(where + ": environment variable " + var + " is not set");
                }
            }
            if (result.put(name, new Upstream(name, url, timeout, secret)) != null) {
                throw new InvalidConfigException(where + ": duplicate name");
            }
        }
        return Map.copyOf(result);
    }

    static Duration parseDuration(String s, String where) {
        try {
            if (s.endsWith("ms")) {
                return Duration.ofMillis(Long.parseLong(s.substring(0, s.length() - 2)));
            }
            if (s.endsWith("s")) {
                return Duration.ofSeconds(Long.parseLong(s.substring(0, s.length() - 1)));
            }
            return Duration.parse(s);
        } catch (RuntimeException e) {
            throw new InvalidConfigException(where + ": timeout must look like 30s, 500ms or PT30S");
        }
    }
}
