package dev.kiselfsecure.gateway.policy;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import tools.jackson.databind.JsonNode;

/**
 * URL allowlist of one agent (ADR-003 Nr. 8): every URL in any argument string must point to an
 * allowed scheme and host, otherwise S1 denies with {@code URL_NOT_ALLOWED} (ATK-004). Entries look
 * like {@code https://wiki.example-firma.de} or {@code https://*.example-firma.de}, optionally with a
 * port. Paths do not matter; data leaves through the host.
 *
 * <p>Parsing is deliberately strict: user info ({@code allowed.de@evil.example}) is skipped, a
 * backslash ends the host like in browsers, and hosts with anything but ASCII letters, digits, dots
 * and hyphens (IDN, IP literals, percent escapes) never match.
 */
public final class UrlAllowlist {

    /** Scheme followed by "://"; the rest up to whitespace or a quote. */
    private static final Pattern URL = Pattern.compile("(?i)([a-z][a-z0-9+.-]*)://[^\\s<>\"'`]*");
    private static final Pattern HOST = Pattern.compile("[a-z0-9-]+(?:\\.[a-z0-9-]+)*");
    private static final Pattern ENTRY = Pattern.compile("([a-z][a-z0-9+.-]*)://(\\*\\.)?([a-z0-9-]+(?:\\.[a-z0-9-]+)+)(?::([0-9]{1,5}))?/?");
    private static final String TRAILING_PUNCTUATION = ".,;:!?)]}";

    record Entry(String scheme, String host, boolean wildcard, int port) {}

    private final List<Entry> entries;

    private UrlAllowlist(List<Entry> entries) {
        this.entries = List.copyOf(entries);
    }

    /** @param node YAML list of entries */
    static UrlAllowlist parse(JsonNode node, String where) {
        if (!node.isArray()) {
            throw new InvalidConfigException(where + ": 'urlAllowlist' must be a list");
        }
        List<Entry> entries = new ArrayList<>();
        for (JsonNode e : node.values()) {
            String raw = e.isString() ? e.stringValue().toLowerCase(Locale.ROOT) : "";
            Matcher m = ENTRY.matcher(raw);
            if (!m.matches()) {
                throw new InvalidConfigException(where + ": urlAllowlist entry '" + e.asString()
                        + "' must look like https://host.example or https://*.host.example");
            }
            int port = m.group(4) == null ? -1 : Integer.parseInt(m.group(4));
            if (port == 0 || port > 65535) {
                throw new InvalidConfigException(where + ": urlAllowlist entry '" + raw + "' has an invalid port");
            }
            entries.add(new Entry(m.group(1), m.group(3), m.group(2) != null, port));
        }
        return new UrlAllowlist(entries);
    }

    /** @return the first URL in any string (keys and values) of {@code node} that is not allowed */
    public Optional<String> firstViolation(JsonNode node) {
        if (node == null) {
            return Optional.empty();
        }
        if (node.isString()) {
            return firstViolation(node.stringValue());
        }
        if (node.isObject()) {
            for (Map.Entry<String, JsonNode> e : node.properties()) {
                Optional<String> v = firstViolation(e.getKey()).or(() -> firstViolation(e.getValue()));
                if (v.isPresent()) {
                    return v;
                }
            }
        }
        if (node.isArray()) {
            for (JsonNode child : node.values()) {
                Optional<String> v = firstViolation(child);
                if (v.isPresent()) {
                    return v;
                }
            }
        }
        return Optional.empty();
    }

    private Optional<String> firstViolation(String text) {
        Matcher m = URL.matcher(text);
        while (m.find()) {
            String url = m.group();
            while (!url.isEmpty() && TRAILING_PUNCTUATION.indexOf(url.charAt(url.length() - 1)) >= 0) {
                url = url.substring(0, url.length() - 1);
            }
            if (!allows(url)) {
                return Optional.of(url);
            }
        }
        return Optional.empty();
    }

    boolean allows(String url) {
        int sep = url.indexOf("://");
        String scheme = url.substring(0, sep).toLowerCase(Locale.ROOT);
        String rest = url.substring(sep + 3);
        int end = rest.length();
        for (char c : new char[] {'/', '?', '#', '\\'}) {
            int i = rest.indexOf(c);
            if (i >= 0 && i < end) {
                end = i;
            }
        }
        String authority = rest.substring(0, end);
        authority = authority.substring(authority.lastIndexOf('@') + 1);
        String host = authority;
        int port = -1;
        int colon = authority.lastIndexOf(':');
        if (colon >= 0) {
            host = authority.substring(0, colon);
            String p = authority.substring(colon + 1);
            if (!p.isEmpty()) {
                if (p.length() > 5 || !p.chars().allMatch(Character::isDigit)) {
                    return false;
                }
                port = Integer.parseInt(p);
            }
        }
        host = host.toLowerCase(Locale.ROOT);
        if (host.endsWith(".")) {
            host = host.substring(0, host.length() - 1);
        }
        if (!HOST.matcher(host).matches()) {
            return false;
        }
        for (Entry e : entries) {
            if (!e.scheme().equals(scheme)) {
                continue;
            }
            boolean hostOk = e.wildcard() ? host.endsWith("." + e.host()) : host.equals(e.host());
            if (hostOk && portOk(e, scheme, port)) {
                return true;
            }
        }
        return false;
    }

    /** Ports compare after defaults are filled in, so https://h and https://h:443 are the same. */
    private static boolean portOk(Entry e, String scheme, int port) {
        int def = switch (scheme) {
            case "https" -> 443;
            case "http" -> 80;
            default -> -1;
        };
        return (e.port() == -1 ? def : e.port()) == (port == -1 ? def : port);
    }
}
