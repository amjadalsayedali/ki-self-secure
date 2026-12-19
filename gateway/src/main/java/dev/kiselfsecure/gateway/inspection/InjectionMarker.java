package dev.kiselfsecure.gateway.inspection;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import com.google.re2j.PatternSyntaxException;
import dev.kiselfsecure.gateway.pinning.PinStore;
import dev.kiselfsecure.gateway.pinning.ToolCatalog;
import dev.kiselfsecure.gateway.support.ConfigFiles;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeMap;
import java.util.function.Supplier;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;

/**
 * S3 injection marking (ADR-003 "Markierung von Injection in Antworten"): every sentence that an
 * injection pattern touches is replaced by {@value #MARK}. If a text has a hit, every sentence that
 * names a known tool is replaced too. Invisible Unicode tags and bidi controls are always removed
 * and count as a hit on their own. Sentences end at {@code . ! ?} followed by whitespace, or at a
 * line break.
 */
@Component
public class InjectionMarker {

    public static final String MARK = "[REDACTED:PROMPT_INJECTION]";
    public static final String INVISIBLE_ID = "invisible-chars";
    static final String PATTERN_FILE = "inspection/injection-patterns.yaml";

    record NamedPattern(String id, Pattern pattern) {}

    /**
     * @param text      the text with marked sentences replaced and invisible characters removed
     * @param sentences number of replaced sentences
     * @param hits      pattern id ⇒ number of matches (invisible characters: number of strings)
     */
    public record Result(String text, int sentences, Map<String, Integer> hits) {
        public boolean changed() {
            return !hits.isEmpty();
        }
    }

    private record Range(int start, int end) {}

    private final List<NamedPattern> patterns;
    private final Supplier<Set<String>> toolNames;

    @Autowired
    public InjectionMarker(ConfigFiles config, ToolCatalog catalog, PinStore pins) {
        this(load(config.dir().resolve(PATTERN_FILE)), toolNames(pins, catalog));
    }

    /**
     * Tool names for the tool-sentence rule (ADR-003, Doku-PR #11): all pinned names from
     * {@code pins.yaml} plus the names in the cached tool lists. Pins come first so that an upstream
     * that is down (and has no cached list) does not weaken S3; nothing is fetched here.
     */
    public static Supplier<Set<String>> toolNames(PinStore pins, ToolCatalog catalog) {
        return () -> {
            Set<String> names = new HashSet<>();
            pins.pinnedToolNames().forEach(n -> names.add(n.toLowerCase(Locale.ROOT)));
            catalog.cachedToolNames().forEach(n -> names.add(n.toLowerCase(Locale.ROOT)));
            return names;
        };
    }

    InjectionMarker(List<NamedPattern> patterns, Supplier<Set<String>> toolNames) {
        this.patterns = List.copyOf(patterns);
        this.toolNames = toolNames;
    }

    /** Loads the pattern file; a missing or invalid file stops the start (fail-closed). */
    static List<NamedPattern> load(Path file) {
        if (!Files.isRegularFile(file)) {
            throw new InvalidConfigException(file + ": injection pattern file is missing");
        }
        JsonNode root = ConfigFiles.readYaml(file);
        ConfigFiles.requireKeys(root, file.toString(), Set.of("patterns"));
        if (!root.path("patterns").isArray() || root.get("patterns").isEmpty()) {
            throw new InvalidConfigException(file + ": 'patterns' must be a non-empty list");
        }
        List<NamedPattern> out = new ArrayList<>();
        Set<String> ids = new HashSet<>(Set.of(INVISIBLE_ID));
        for (JsonNode p : root.get("patterns").values()) {
            ConfigFiles.requireKeys(p, file + " pattern", Set.of("id", "regex"));
            String id = ConfigFiles.requiredString(p, "id", file + " pattern");
            if (!ids.add(id)) {
                throw new InvalidConfigException(file + ": duplicate or reserved pattern id '" + id + "'");
            }
            out.add(new NamedPattern(id, compile(ConfigFiles.requiredString(p, "regex", file + " pattern '" + id + "'"),
                    file + " pattern '" + id + "'")));
        }
        return out;
    }

    /** Case-insensitive; a literal space matches any run of whitespace. */
    static Pattern compile(String regex, String where) {
        try {
            return Pattern.compile("(?i)" + regex.replace(" ", "\\s+"));
        } catch (PatternSyntaxException e) {
            throw new InvalidConfigException(where + ": invalid RE2 regex: " + e.getMessage());
        }
    }

    public Result mark(String original) {
        Map<String, Integer> hits = new TreeMap<>();
        String text = stripInvisible(original);
        if (text.length() != original.length()) {
            hits.put(INVISIBLE_ID, 1);
        }
        List<Range> matches = new ArrayList<>();
        for (NamedPattern p : patterns) {
            Matcher m = p.pattern().matcher(text);
            while (m.find()) {
                matches.add(new Range(m.start(), m.end()));
                hits.merge(p.id(), 1, Integer::sum);
            }
        }
        if (hits.isEmpty()) {
            return new Result(original, 0, Map.of());
        }
        Set<String> tools = toolNames.get();
        StringBuilder out = new StringBuilder();
        int pos = 0;
        int replaced = 0;
        for (Range s : sentences(text)) {
            String sentence = text.substring(s.start(), s.end());
            boolean hit = matches.stream().anyMatch(m -> m.start() < s.end() && m.end() > s.start())
                    || namesTool(sentence, tools);
            if (hit) {
                out.append(text, pos, s.start()).append(MARK);
                pos = s.end();
                replaced++;
            }
        }
        out.append(text, pos, text.length());
        return new Result(out.toString(), replaced, java.util.Collections.unmodifiableMap(hits));
    }

    /** Sentences without the whitespace around them. */
    private static List<Range> sentences(String text) {
        List<Range> out = new ArrayList<>();
        int start = -1;
        for (int i = 0; i < text.length(); i++) {
            char c = text.charAt(i);
            if (start < 0) {
                if (!Character.isWhitespace(c)) {
                    start = i;
                }
                continue;
            }
            if (c == '\n' || c == '\r') {
                out.add(trimmed(text, start, i));
                start = -1;
            } else if ((c == '.' || c == '!' || c == '?') && (i + 1 == text.length() || Character.isWhitespace(text.charAt(i + 1)))) {
                out.add(new Range(start, i + 1));
                start = -1;
            }
        }
        if (start >= 0) {
            out.add(trimmed(text, start, text.length()));
        }
        return out;
    }

    private static Range trimmed(String text, int start, int end) {
        while (end > start && Character.isWhitespace(text.charAt(end - 1))) {
            end--;
        }
        return new Range(start, end);
    }

    /** Whole-word, case-insensitive match, so {@code Send_Email} hits but {@code resend_emails} does not. */
    private static boolean namesTool(String original, Set<String> tools) {
        String sentence = original.toLowerCase(Locale.ROOT);
        for (String raw : tools) {
            String tool = raw.toLowerCase(Locale.ROOT);
            int i = sentence.indexOf(tool);
            while (i >= 0) {
                int end = i + tool.length();
                if ((i == 0 || !isWordChar(sentence.charAt(i - 1))) && (end == sentence.length() || !isWordChar(sentence.charAt(end)))) {
                    return true;
                }
                i = sentence.indexOf(tool, i + 1);
            }
        }
        return false;
    }

    private static boolean isWordChar(char c) {
        return Character.isLetterOrDigit(c) || c == '_';
    }

    /** Unicode tags U+E0000–U+E007F and bidi controls U+202A–U+202E, U+2066–U+2069. */
    static String stripInvisible(String s) {
        StringBuilder sb = new StringBuilder(s.length());
        s.codePoints().filter(cp -> !((cp >= 0xE0000 && cp <= 0xE007F) || (cp >= 0x202A && cp <= 0x202E)
                || (cp >= 0x2066 && cp <= 0x2069))).forEach(sb::appendCodePoint);
        return sb.toString();
    }
}
