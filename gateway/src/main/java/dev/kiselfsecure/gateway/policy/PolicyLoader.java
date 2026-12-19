package dev.kiselfsecure.gateway.policy;

import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import java.nio.file.Path;
import java.time.Duration;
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

    private static final org.slf4j.Logger log = org.slf4j.LoggerFactory.getLogger(PolicyLoader.class);

    private static final Set<String> RESERVED_IDS = Set.of("default", "sensitive-data", "url-allowlist");
    private static final Set<String> RULE_KEYS = Set.of("id", "tool", "action", "args", "blockAfterUntrusted");
    private static final Set<String> FILE_KEYS = Set.of("agent", "rules", "urlAllowlist", "untrustedSources", "untrustedWindow");
    private static final Set<String> ARG_KEYS = Set.of("required", "maxLength", "matches", "equals", "in", "any");

    private PolicyLoader() {}

    /**
     * Rules, URL allowlists and data-flow settings per agent id. An agent without {@code urlAllowlist}
     * has no URL check; an agent without {@code untrustedSources} is never marked (ADR-008).
     */
    public record Loaded(Map<String, List<Rule>> rules, Map<String, UrlAllowlist> urlAllowlists,
                         Map<String, UntrustedInput> untrustedInputs) {}

    /** @return rules per agent id, in file order */
    public static Map<String, List<Rule>> load(List<Path> files) {
        return loadAll(files).rules();
    }

    public static Loaded loadAll(List<Path> files) {
        Map<String, List<Rule>> byAgent = new HashMap<>();
        Map<String, UrlAllowlist> urls = new HashMap<>();
        Map<String, UntrustedInput> untrusted = new HashMap<>();
        for (Path file : files) {
            JsonNode root = ConfigFiles.readYaml(file);
            ConfigFiles.requireKeys(root, file.toString(), FILE_KEYS);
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
            warnAboutReopenedRules(parsed, file.toString());
            if (root.has("urlAllowlist")) {
                urls.put(agent, UrlAllowlist.parse(root.get("urlAllowlist"), file.toString()));
            }
            UntrustedInput input = parseUntrustedInput(root, file.toString());
            if (input != null) {
                untrusted.put(agent, input);
            } else if (parsed.stream().anyMatch(Rule::blockAfterUntrusted)) {
                // The flag could never take effect: say so at start instead of silently allowing.
                throw new InvalidConfigException(file + ": blockAfterUntrusted needs 'untrustedSources'");
            }
        }
        return new Loaded(Map.copyOf(byAgent), Map.copyOf(urls), Map.copyOf(untrusted));
    }

    /**
     * ADR-008 Nr. 3: a later allow rule without the flag for the same tool is used while the flagged
     * rule is skipped. That is how an intended exception works when it comes first (internal mail),
     * but placed after the flagged rule it may silently reopen the outbound channel. Warn, do not fail.
     *
     * @return the ids of such later rules, for tests
     */
    static List<String> warnAboutReopenedRules(List<Rule> rules, String file) {
        List<String> reopening = new ArrayList<>();
        for (int i = 0; i < rules.size(); i++) {
            Rule flagged = rules.get(i);
            if (!flagged.blockAfterUntrusted()) {
                continue;
            }
            for (Rule later : rules.subList(i + 1, rules.size())) {
                if (later.action() == Action.ALLOW && !later.blockAfterUntrusted()
                        && later.appliesTo(flagged.upstream(), flagged.tool()) && !reopening.contains(later.id())) {
                    reopening.add(later.id());
                    log.warn("{}: rule '{}' allows {}/{} after '{}' with blockAfterUntrusted and still applies after "
                            + "untrusted reads; put it first if it is meant as an exception (ADR-008)",
                            file, later.id(), later.upstream(), later.tool(), flagged.id());
                }
            }
        }
        return reopening;
    }

    /** ADR-008. @return null if the file names no untrusted sources */
    static UntrustedInput parseUntrustedInput(JsonNode root, String file) {
        if (!root.has("untrustedSources")) {
            if (root.has("untrustedWindow")) {
                throw new InvalidConfigException(file + ": 'untrustedWindow' needs 'untrustedSources'");
            }
            return null;
        }
        JsonNode list = root.get("untrustedSources");
        if (!list.isArray() || list.isEmpty()) {
            throw new InvalidConfigException(file + ": 'untrustedSources' must be a non-empty list");
        }
        Set<String> sources = new HashSet<>();
        for (JsonNode s : list.values()) {
            if (!s.isString()) {
                throw new InvalidConfigException(file + ": 'untrustedSources' entries must be strings");
            }
            requireToolRef(s.stringValue(), file + " untrustedSources");
            sources.add(s.stringValue());
        }
        Duration window = UntrustedInput.DEFAULT_WINDOW;
        if (root.has("untrustedWindow")) {
            window = parseWindow(root.get("untrustedWindow").asString(), file + " untrustedWindow");
        }
        return new UntrustedInput(sources, window);
    }

    static Duration parseWindow(String s, String where) {
        Duration d;
        try {
            long n = Long.parseLong(s.substring(0, s.length() - 1));
            d = switch (s.charAt(s.length() - 1)) {
                case 's' -> Duration.ofSeconds(n);
                case 'm' -> Duration.ofMinutes(n);
                case 'h' -> Duration.ofHours(n);
                default -> throw new NumberFormatException();
            };
        } catch (RuntimeException e) {
            throw new InvalidConfigException(where + ": must look like 90s, 30m or 2h");
        }
        if (d.isNegative() || d.isZero() || d.compareTo(UntrustedInput.MAX_WINDOW) > 0) {
            throw new InvalidConfigException(where + ": must be more than 0 and at most 24h");
        }
        return d;
    }

    private static void requireToolRef(String tool, String where) {
        int slash = tool.indexOf('/');
        if (slash <= 0 || slash == tool.length() - 1 || tool.indexOf('/', slash + 1) >= 0) {
            throw new InvalidConfigException(where + ": tool must look like <upstream>/<tool>");
        }
    }

    static Rule parseRule(JsonNode r, String file) {
        ConfigFiles.requireKeys(r, file + " rule", RULE_KEYS);
        String id = ConfigFiles.requiredString(r, "id", file + " rule");
        String where = file + " rule '" + id + "'";
        String tool = ConfigFiles.requiredString(r, "tool", where);
        requireToolRef(tool, where);
        int slash = tool.indexOf('/');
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
        boolean blockAfterUntrusted = false;
        if (r.has("blockAfterUntrusted")) {
            if (!r.get("blockAfterUntrusted").isBoolean()) {
                throw new InvalidConfigException(where + ": blockAfterUntrusted must be true or false");
            }
            blockAfterUntrusted = r.get("blockAfterUntrusted").booleanValue();
        }
        if (blockAfterUntrusted && action == Action.DENY) {
            throw new InvalidConfigException(where + ": blockAfterUntrusted makes no sense on a deny rule");
        }
        return new Rule(id, tool.substring(0, slash), tool.substring(slash + 1), action,
                args == null ? null : Map.copyOf(args), blockAfterUntrusted);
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
