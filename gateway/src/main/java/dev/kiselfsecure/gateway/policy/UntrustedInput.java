package dev.kiselfsecure.gateway.policy;

import java.time.Duration;
import java.util.Set;

/**
 * Data-flow settings of one agent (ADR-008): the tools whose results count as untrusted input, and
 * how long the agent stays marked after it last read from one of them.
 *
 * @param sources tools as {@code <upstream>/<tool>}
 */
public record UntrustedInput(Set<String> sources, Duration window) {

    public static final Duration DEFAULT_WINDOW = Duration.ofMinutes(30);
    public static final Duration MAX_WINDOW = Duration.ofHours(24);

    public UntrustedInput {
        sources = Set.copyOf(sources);
    }

    public boolean isSource(String upstream, String tool) {
        return sources.contains(upstream + "/" + tool);
    }
}
