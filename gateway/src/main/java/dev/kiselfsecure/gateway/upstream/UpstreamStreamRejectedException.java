package dev.kiselfsecure.gateway.upstream;

/**
 * The upstream answered with SSE or {@code resultType: "input_required"}. The firewall cannot inspect
 * either, so the answer is discarded (fail-closed, architektur.md §4.1 step 6, ATK-028).
 */
public class UpstreamStreamRejectedException extends UpstreamException {

    public UpstreamStreamRejectedException(String message) {
        super(message);
    }
}
