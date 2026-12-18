package dev.kiselfsecure.gateway.pinning;

import dev.kiselfsecure.gateway.support.Canonical;
import dev.kiselfsecure.gateway.support.Json;
import dev.kiselfsecure.gateway.upstream.Upstream;
import dev.kiselfsecure.gateway.upstream.UpstreamClient;
import dev.kiselfsecure.gateway.upstream.UpstreamException;
import java.time.Clock;
import java.time.Instant;
import java.util.Collection;
import java.util.Collections;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Last tool list per upstream with fingerprints (architektur.md §4.2). The gateway fetches the list
 * itself, so a tools/call is checked against what the upstream offers now, not what the agent saw.
 */
@Component
public class ToolCatalog {

    private static final Logger log = LoggerFactory.getLogger(ToolCatalog.class);
    static final long MAX_AGE_MS = 60_000;
    private static final int MAX_PAGES = 50;

    public record Entry(ObjectNode tool, String fingerprint) {}

    public record Snapshot(Map<String, Entry> tools, Instant fetchedAt, long ttlMs) {}

    private final UpstreamClient client;
    private final Clock clock;
    private final Map<String, Snapshot> cache = new ConcurrentHashMap<>();

    @Autowired
    public ToolCatalog(UpstreamClient client) {
        this(client, Clock.systemUTC());
    }

    ToolCatalog(UpstreamClient client, Clock clock) {
        this.client = client;
        this.clock = clock;
    }

    /** Cached list if still fresh (upstream ttlMs, at most 60 s), otherwise fetched again. */
    public Snapshot current(Upstream upstream) {
        Snapshot s = cache.get(upstream.name());
        if (s != null && clock.instant().isBefore(s.fetchedAt().plusMillis(Math.min(s.ttlMs(), MAX_AGE_MS)))) {
            return s;
        }
        return refresh(upstream);
    }

    /** Fetches every page (pagination is completed before filtering). Failure throws: callers deny. */
    public Snapshot refresh(Upstream upstream) {
        Map<String, Entry> tools = new LinkedHashMap<>();
        Set<String> cursors = new HashSet<>();
        long ttl = Long.MAX_VALUE;
        String cursor = null;
        for (int page = 0; ; page++) {
            if (page >= MAX_PAGES) {
                throw new UpstreamException("Upstream " + upstream.name() + " tool list has more than " + MAX_PAGES + " pages");
            }
            ObjectNode params = Json.object();
            if (cursor != null) {
                params.put("cursor", cursor);
            }
            ObjectNode result = client.request(upstream, "tools/list", params);
            ttl = Math.min(ttl, Math.max(0, result.path("ttlMs").asLong(0)));
            JsonNode list = result.path("tools");
            if (!list.isArray()) {
                throw new UpstreamException("Upstream " + upstream.name() + " sent no tools array");
            }
            for (JsonNode t : list.values()) {
                if (!t.isObject() || !t.path("name").isString()) {
                    throw new UpstreamException("Upstream " + upstream.name() + " sent a tool without name");
                }
                String name = t.get("name").stringValue();
                if (tools.put(name, new Entry((ObjectNode) t, Canonical.fingerprint(t))) != null) {
                    // Two tools with one name: which one would the agent get? Refuse the list.
                    throw new UpstreamException("Upstream " + upstream.name() + " lists tool '" + name + "' twice");
                }
            }
            cursor = result.path("nextCursor").asString(null);
            if (cursor == null || !cursors.add(cursor)) {
                break;
            }
        }
        Snapshot s = new Snapshot(Collections.unmodifiableMap(tools), clock.instant(), ttl == Long.MAX_VALUE ? 0 : ttl);
        cache.put(upstream.name(), s);
        return s;
    }

    /**
     * Names of all tools of the given upstreams (S3 injection marking, ADR-003), from the cache or
     * fetched if stale. An upstream whose list cannot be fetched is skipped: a response must still be
     * deliverable, and the tool-name rule only widens what is redacted.
     */
    public Set<String> toolNames(Collection<Upstream> upstreams) {
        Set<String> names = new HashSet<>();
        for (Upstream u : upstreams) {
            try {
                names.addAll(current(u).tools().keySet());
            } catch (UpstreamException e) {
                log.warn("Tool list of {} unavailable for injection marking: {}", u.name(), e.getMessage());
            }
        }
        return names;
    }

    /** Test support: start with an empty catalog. */
    public void clear() {
        cache.clear();
    }
}
