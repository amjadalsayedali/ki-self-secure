package dev.kiselfsecure.gateway.upstream;

import java.net.URI;
import java.time.Duration;

/**
 * One configured MCP server. {@code secret} is the gateway's own credential for it, read from the
 * environment variable named in {@code auth.secretEnv}; the agent token is never forwarded.
 */
public record Upstream(String name, URI url, Duration timeout, String secret) {

    @Override
    public String toString() {
        return "Upstream[" + name + ", " + url + ", timeout=" + timeout + (secret != null ? ", auth=bearer" : "") + "]";
    }
}
