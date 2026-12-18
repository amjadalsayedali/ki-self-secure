package dev.kiselfsecure.gateway.support;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import tools.jackson.core.StreamReadFeature;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Reads the read-only configuration directory (architektur.md §5.3). Every loader validates
 * strictly: an invalid file stops the gateway from starting.
 */
@Component
public class ConfigFiles {

    private static final ObjectMapper YAML = YAMLMapper.builder()
            .enable(StreamReadFeature.STRICT_DUPLICATE_DETECTION)
            .build();

    private final Path dir;

    public ConfigFiles(@Value("${kss.config-dir:config}") String dir) {
        this.dir = Path.of(dir).toAbsolutePath().normalize();
    }

    public Path dir() {
        return dir;
    }

    public JsonNode readYaml(String relative) {
        return readYaml(dir.resolve(relative));
    }

    public static JsonNode readYaml(Path file) {
        try {
            JsonNode node = YAML.readTree(file.toFile());
            if (node == null || node.isMissingNode() || node.isNull()) {
                throw new InvalidConfigException(file + ": file is empty");
            }
            return node;
        } catch (tools.jackson.core.JacksonException e) {
            throw new InvalidConfigException(file + ": " + e.getOriginalMessage());
        }
    }

    public List<Path> yamlFilesIn(String relative) {
        Path sub = dir.resolve(relative);
        if (!Files.isDirectory(sub)) {
            return List.of();
        }
        try (Stream<Path> files = Files.list(sub)) {
            return files.filter(p -> p.toString().endsWith(".yaml") || p.toString().endsWith(".yml")).sorted().toList();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** SHA-256 over all files below the config directory (path and content), for the CONFIG_LOADED entry. */
    public String sha256() {
        try (Stream<Path> files = Files.walk(dir)) {
            MessageDigest md = MessageDigest.getInstance("SHA-256");
            for (Path p : files.filter(Files::isRegularFile).sorted().toList()) {
                md.update(dir.relativize(p).toString().replace('\\', '/').getBytes(StandardCharsets.UTF_8));
                md.update((byte) 0);
                md.update(Files.readAllBytes(p));
                md.update((byte) 0);
            }
            return HexFormat.of().formatHex(md.digest());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Fails if {@code node} has keys other than {@code allowed}. */
    public static void requireKeys(JsonNode node, String where, Set<String> allowed) {
        if (!node.isObject()) {
            throw new InvalidConfigException(where + ": expected a mapping");
        }
        Collection<String> names = node.propertyNames();
        for (String name : names) {
            if (!allowed.contains(name)) {
                throw new InvalidConfigException(where + ": unknown key '" + name + "' (allowed: " + allowed + ")");
            }
        }
    }

    public static String requiredString(JsonNode node, String key, String where) {
        JsonNode v = node.get(key);
        if (v == null || !v.isString() || v.stringValue().isBlank()) {
            throw new InvalidConfigException(where + ": '" + key + "' must be a non-empty string");
        }
        return v.stringValue();
    }
}
