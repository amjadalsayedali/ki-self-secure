package dev.kiselfsecure.gateway.support;

import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.databind.json.JsonMapper;
import tools.jackson.databind.node.ObjectNode;

/** Shared JSON mapper. Rejects duplicate keys for every message we parse (architektur.md §5.5, ATK-026). */
public final class Json {

    public static final ObjectMapper STRICT = JsonMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private Json() {}

    public static ObjectNode object() {
        return STRICT.createObjectNode();
    }
}
