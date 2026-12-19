package dev.kiselfsecure.gateway.policy;

import dev.kiselfsecure.gateway.pipeline.CallContext;
import java.time.Clock;
import java.time.Instant;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import java.util.concurrent.ConcurrentMap;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Remembers per agent until when it counts as having read untrusted input (ADR-008).
 *
 * <p>A source call marks the agent when the firewall forwards it to the upstream, i.e. after its
 * DECISION entry is written and before the data comes back. A call decided before that moment cannot
 * carry the data, so parallel calls need no extra ordering. Calls that were blocked never mark.
 *
 * <p>The state lives in memory, per gateway instance. Because a restart would forget earlier reads,
 * every agent with untrusted sources starts out marked for its window (fail-closed, ADR-008 Nr. 7).
 */
@Component
public class UntrustedInputTracker {

    private final PolicyEngine engine;
    private final ConcurrentMap<String, Instant> markedUntil = new ConcurrentHashMap<>();

    @Autowired
    public UntrustedInputTracker(PolicyEngine engine,
                                 @Value("${kss.dataflow.mark-on-start:true}") boolean markOnStart) {
        this(engine, markOnStart, Clock.systemUTC());
    }

    /** Unmarked at start: for unit tests only. */
    UntrustedInputTracker(PolicyEngine engine) {
        this(engine, false, Clock.systemUTC());
    }

    UntrustedInputTracker(PolicyEngine engine, boolean markOnStart, Clock clock) {
        this.engine = engine;
        if (markOnStart) {
            Instant now = clock.instant();
            for (String agent : engine.agents()) {
                engine.untrustedInput(agent).ifPresent(cfg -> markedUntil.put(agent, now.plus(cfg.window())));
            }
        }
    }

    /** Call for every tools/call that is forwarded to the upstream. */
    public void recordForwarded(CallContext ctx) {
        Optional<UntrustedInput> cfg = engine.untrustedInput(ctx.agentId());
        if (cfg.isEmpty() || !cfg.get().isSource(ctx.upstream(), ctx.toolName())) {
            return;
        }
        Instant until = ctx.receivedAt().plus(cfg.get().window());
        markedUntil.merge(ctx.agentId(), until, (a, b) -> a.isAfter(b) ? a : b);
    }

    /** Whether the agent read untrusted input within its window before {@code now}. */
    public boolean hasReadUntrusted(String agentId, Instant now) {
        Instant until = markedUntil.get(agentId);
        return until != null && now.isBefore(until);
    }

    /** Test support: fresh state per corpus case (runner contract item 1). */
    public void clear() {
        markedUntil.clear();
    }
}
