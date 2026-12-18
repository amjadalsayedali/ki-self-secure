package dev.kiselfsecure.gateway.transport;

import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.HexFormat;
import java.util.List;
import java.util.Optional;
import java.util.Set;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * Agents and the SHA-256 of their bearer tokens (architektur.md §5.3). Tokens have at least 256 bits of
 * randomness, so an unsalted hash suffices. Every lookup compares against all agents in constant time.
 */
@Component
public class AgentRegistry {

    private record Agent(String id, byte[] tokenSha256) {}

    private final List<Agent> agents;

    @Autowired
    public AgentRegistry(ConfigFiles config) {
        this(config.readYaml("agents.yaml"));
    }

    AgentRegistry(JsonNode root) {
        ConfigFiles.requireKeys(root, "agents.yaml", Set.of("agents"));
        if (!root.path("agents").isArray()) {
            throw new InvalidConfigException("agents.yaml: 'agents' must be a list");
        }
        List<Agent> list = new ArrayList<>();
        Set<String> ids = new HashSet<>();
        for (JsonNode a : root.get("agents").values()) {
            ConfigFiles.requireKeys(a, "agents.yaml entry", Set.of("id", "tokenSha256"));
            String id = ConfigFiles.requiredString(a, "id", "agents.yaml entry");
            String hash = ConfigFiles.requiredString(a, "tokenSha256", "agents.yaml '" + id + "'");
            if (!hash.matches("[0-9a-f]{64}")) {
                throw new InvalidConfigException("agents.yaml '" + id + "': tokenSha256 must be 64 lower-case hex digits");
            }
            if (!ids.add(id)) {
                throw new InvalidConfigException("agents.yaml: duplicate id '" + id + "'");
            }
            list.add(new Agent(id, HexFormat.of().parseHex(hash)));
        }
        this.agents = List.copyOf(list);
    }

    /** @param authorization the raw Authorization header, may be null */
    public Optional<String> authenticate(String authorization) {
        if (authorization == null || !authorization.regionMatches(true, 0, "Bearer ", 0, 7)) {
            return Optional.empty();
        }
        byte[] given = Canonical.sha256(authorization.substring(7).trim().getBytes(StandardCharsets.UTF_8));
        String match = null;
        for (Agent a : agents) {
            // No early exit: timing does not reveal which entry matched.
            if (MessageDigest.isEqual(given, a.tokenSha256()) && match == null) {
                match = a.id();
            }
        }
        return Optional.ofNullable(match);
    }

    public Set<String> ids() {
        Set<String> ids = new HashSet<>();
        agents.forEach(a -> ids.add(a.id()));
        return ids;
    }
}
