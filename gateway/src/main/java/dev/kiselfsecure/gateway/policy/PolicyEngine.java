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

    private final Map<String, List<Rule>> rulesByAgent;
    private final Map<String, UrlAllowlist> urlAllowlists;

    @Autowired
    public PolicyEngine(ConfigFiles config) {
        this(PolicyLoader.loadAll(config.yamlFilesIn("policies")));
    }

    public PolicyEngine(PolicyLoader.Loaded loaded) {
        this.rulesByAgent = Map.copyOf(loaded.rules());
        this.urlAllowlists = Map.copyOf(loaded.urlAllowlists());
    }

    public PolicyEngine(Map<String, List<Rule>> rulesByAgent) {
        this(new PolicyLoader.Loaded(rulesByAgent, Map.of()));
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
        for (Rule rule : rulesByAgent.getOrDefault(agentId, List.of())) {
            if (rule.appliesTo(upstream, tool) && rule.matches(arguments)) {
                return switch (rule.action()) {
                    case ALLOW -> Decision.allow(StageId.POLICY, rule.id());
                    case DENY -> Decision.deny(StageId.POLICY, rule.id(), "RULE_DENY");
                    // No approval workflow before January: treated like DENY (architektur.md §4.1 step 5).
                    case APPROVE -> Decision.deny(StageId.POLICY, rule.id(), "APPROVAL_UNAVAILABLE");
                };
            }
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
