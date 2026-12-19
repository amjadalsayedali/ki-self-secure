package dev.kiselfsecure.gateway.policy;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.support.ConfigFiles;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/** Evaluates the rules of one agent (ADR-003): first matching rule wins, otherwise default deny. */
@Component
public class PolicyEngine {

    public static final String DEFAULT_RULE = "default";
    public static final String URL_RULE = "url-allowlist";
    public static final String UNTRUSTED_DATA_FLOW = "UNTRUSTED_DATA_FLOW";

    private final Map<String, List<Rule>> rulesByAgent;
    private final Map<String, UrlAllowlist> urlAllowlists;
    private final Map<String, UntrustedInput> untrustedInputs;

    @Autowired
    public PolicyEngine(ConfigFiles config) {
        this(PolicyLoader.loadAll(config.yamlFilesIn("policies")));
    }

    public PolicyEngine(PolicyLoader.Loaded loaded) {
        this.rulesByAgent = Map.copyOf(loaded.rules());
        this.urlAllowlists = Map.copyOf(loaded.urlAllowlists());
        this.untrustedInputs = Map.copyOf(loaded.untrustedInputs());
    }

    public PolicyEngine(Map<String, List<Rule>> rulesByAgent) {
        this(new PolicyLoader.Loaded(rulesByAgent, Map.of(), Map.of()));
    }

    /** Data-flow settings of the agent (ADR-008); empty if its policy names no untrusted sources. */
    public Optional<UntrustedInput> untrustedInput(String agentId) {
        return Optional.ofNullable(untrustedInputs.get(agentId));
    }

    /**
     * URL allowlist of the agent (ADR-003 Nr. 8). Agents without one get no URL check.
     *
     * @return {@code DENY URL_NOT_ALLOWED} if any argument holds a URL outside the list
     */
    public Optional<Decision> checkUrls(String agentId, JsonNode arguments) {
        UrlAllowlist allowlist = urlAllowlists.get(agentId);
        if (allowlist == null || allowlist.firstViolation(arguments).isEmpty()) {
            return Optional.empty();
        }
        return Optional.of(Decision.deny(StageId.POLICY, URL_RULE, "URL_NOT_ALLOWED"));
    }

    public Decision evaluate(String agentId, String upstream, String tool, JsonNode arguments) {
        return evaluate(agentId, upstream, tool, arguments, false);
    }

    /**
     * First matching rule wins (ADR-003). With {@code readUntrusted}, rules marked
     * {@code blockAfterUntrusted} are skipped (ADR-008). If no later rule matches either, the call is
     * denied with {@code UNTRUSTED_DATA_FLOW} and the id of the first skipped rule, so audit and error
     * message say why a call that is allowed in a clean context was blocked.
     */
    public Decision evaluate(String agentId, String upstream, String tool, JsonNode arguments, boolean readUntrusted) {
        Rule skipped = null;
        for (Rule rule : rulesByAgent.getOrDefault(agentId, List.of())) {
            if (rule.appliesTo(upstream, tool) && rule.matches(arguments)) {
                if (readUntrusted && rule.blockAfterUntrusted()) {
                    if (skipped == null) {
                        skipped = rule;
                    }
                    continue;
                }
                return switch (rule.action()) {
                    case ALLOW -> Decision.allow(StageId.POLICY, rule.id());
                    case DENY -> Decision.deny(StageId.POLICY, rule.id(), "RULE_DENY");
                    // No approval workflow before January: treated like DENY (architektur.md §4.1 step 5).
                    case APPROVE -> Decision.deny(StageId.POLICY, rule.id(), "APPROVAL_UNAVAILABLE");
                };
            }
        }
        if (skipped != null) {
            return Decision.deny(StageId.POLICY, skipped.id(), UNTRUSTED_DATA_FLOW);
        }
        return Decision.deny(StageId.POLICY, DEFAULT_RULE, "NO_MATCHING_RULE");
    }

    /** Whether the agent may use the tool at all, i.e. some allow/approve rule names it (tools/list filter). */
    public boolean mayList(String agentId, String upstream, String tool) {
        for (Rule rule : rulesByAgent.getOrDefault(agentId, List.of())) {
            if (rule.appliesTo(upstream, tool)) {
                return rule.action() != Action.DENY;
            }
        }
        return false;
    }

    public java.util.Set<String> agents() {
        return rulesByAgent.keySet();
    }
}
