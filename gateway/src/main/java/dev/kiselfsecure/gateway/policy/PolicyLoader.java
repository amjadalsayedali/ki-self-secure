package dev.kiselfsecure.gateway.policy;

import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import tools.jackson.databind.JsonNode;

/** Loads and validates {@code policies/<agent>.yaml} (ADR-003). Any error stops the start. */
public final class PolicyLoader {

    private static final Set<String> RESERVED_IDS = Set.of("default", "sensitive-data", "url-allowlist");
    private static final Set<String> RULE_KEYS = Set.of("id", "tool", "action", "args");
    private static final Set<String> ARG_KEYS = Set.of("required", "maxLength", "matches", "equals", "in", "any");

    private PolicyLoader() {}

    /** Rules and URL allowlists per agent id. An agent without {@code urlAllowlist} has no URL check. */
    public record Loaded(Map<String, List<Rule>> rules, Map<String, UrlAllowlist> urlAllowlists) {}

    /** @return rules per agent id, in file order */
    public static Map<String, List<Rule>> load(List<Path> files) {
        return loadAll(files).rules();
    }

    public static Loaded loadAll(List<Path> files) {
        Map<String, List<Rule>> byAgent = new HashMap<>();
        Map<String, UrlAllowlist> urls = new HashMap<>();
        for (Path file : files) {
            JsonNode root = ConfigFiles.readYaml(file);
            ConfigFiles.requireKeys(root, file.toString(), Set.of("agent", "rules", "urlAllowlist"));
            String agent = ConfigFiles.requiredString(root, "agent", file.toString());
            if (byAgent.containsKey(agent)) {
                throw new InvalidConfigException(file + ": second policy file for agent '" + agent + "'");
            }
            JsonNode rules = root.path("rules");
            if (!rules.isArray()) {
                throw new InvalidConfigException(file + ": 'rules' must be a list");
            }
            List<Rule> parsed = new ArrayList<>();
            Set<String> ids = new HashSet<>();
            for (JsonNode r : rules.values()) {
                Rule rule = parseRule(r, file.toString());
                if (!ids.add(rule.id())) {
                    throw new InvalidConfigException(file + ": duplicate rule id '" + rule.id() + "'");
                }
                if (RESERVED_IDS.contains(rule.id())) {
                    throw new InvalidConfigException(file + ": rule id '" + rule.id() + "' is reserved");
                }
                parsed.add(rule);
            }
            byAgent.put(agent, List.copyOf(parsed));
            if (root.has("urlAllowlist")) {
                urls.put(agent, UrlAllowlist.parse(root.get("urlAllowlist"), file.toString()));
            }
        }
        return new Loaded(Map.copyOf(byAgent), Map.copyOf(urls));
    }

    static Rule parseRule(JsonNode r, String file) {
        ConfigFiles.requireKeys(r, file + " rule", RULE_KEYS);
        String id = ConfigFiles.requiredString(r, "id", file + " rule");
        String where = file + " rule '" + id + "'";
        String tool = ConfigFiles.requiredString(r, "tool", where);
        int slash = tool.indexOf('/');
        if (slash <= 0 || slash == tool.length() - 1 || tool.indexOf('/', slash + 1) >= 0) {
            throw new InvalidConfigException(where + ": tool must look like <upstream>/<tool>");
        }
        Action action;
        try {
            action = Action.valueOf(ConfigFiles.requiredString(r, "action", where).toUpperCase(Locale.ROOT));
        } catch (IllegalArgumentException e) {
            throw new InvalidConfigException(where + ": action must be allow, deny or approve");
        }
        Map<String, ArgCondition> args = null;
        if (r.has("args")) {
            JsonNode a = r.get("args");
            if (!a.isObject()) {
                throw new InvalidConfigException(where + ": 'args' must be a mapping");
            }
            args = new LinkedHashMap<>();
            for (Map.Entry<String, JsonNode> e : a.properties()) {
                args.put(e.getKey(), parseCondition(e.getValue(), where + " arg '" + e.getKey() + "'"));
            }
        }
        return new Rule(id, tool.substring(0, slash), tool.substring(slash + 1), action,
                args == null ? null : Map.copyOf(args));
    }

    static ArgCondition parseCondition(JsonNode c, String where) {
        ConfigFiles.requireKeys(c, where, ARG_KEYS);
        boolean required = c.path("required").asBoolean(false);
        boolean any = c.path("any").asBoolean(false);
        Integer maxLength = null;
        if (c.has("maxLength")) {
            if (!c.get("maxLength").canConvertToInt() || c.get("maxLength").intValue() < 0) {
                throw new InvalidConfigException(where + ": maxLength must be a non-negative integer");
            }
            maxLength = c.get("maxLength").intValue();
        }
        Pattern matches = null;
        if (c.has("matches")) {
            String regex = ConfigFiles.requiredString(c, "matches", where);
            try {
                // Anchoring is enforced by Matcher.matches(); the group keeps alternations intact.
                matches = Pattern.compile("(?:" + regex + ")");
            } catch (PatternSyntaxException e) {
                throw new InvalidConfigException(where + ": invalid RE2 regex: " + e.getMessage());
            }
        }
        String equalsValue = c.has("equals") ? c.get("equals").asString() : null;
        List<String> in = null;
        if (c.has("in")) {
            if (!c.get("in").isArray()) {
                throw new InvalidConfigException(where + ": 'in' must be a list");
            }
            in = c.get("in").values().stream().map(JsonNode::asString).toList();
        }
        boolean hasCheck = any || matches != null || equalsValue != null || in != null;
        if (!hasCheck) {
            // Strict by construction: an argument without a check must say "any: true" visibly.
            throw new InvalidConfigException(where + ": needs one of matches, equals, in or any: true");
        }
        if (any && (matches != null || equalsValue != null || in != null)) {
            throw new InvalidConfigException(where + ": 'any' cannot be combined with matches, equals or in");
        }
        return new ArgCondition(required, maxLength, matches, equalsValue, in, any);
    }
}
