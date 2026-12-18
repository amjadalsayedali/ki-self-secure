package dev.kiselfsecure.attacks;

import static org.assertj.core.api.Assertions.assertThat;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.HashSet;
import java.util.List;
import java.util.Set;
import java.util.stream.Stream;

import org.junit.jupiter.api.Test;

import tools.jackson.databind.JsonNode;
import tools.jackson.databind.ObjectMapper;
import tools.jackson.dataformat.yaml.YAMLMapper;

/**
 * Structural checks on the attack corpus that run in every build.
 *
 * <p>The full schema and fixture validation is done by corpus/scripts/check_corpus.py in CI.
 * Replaying the cases against a running gateway follows in a later task.
 */
class CorpusTests {

    private static final Path CASES = Path.of("src/test/resources/corpus/cases");
    private static final ObjectMapper YAML = YAMLMapper.builder().build();

    @Test
    void everyCaseParsesAndHasMatchingIdAndKind() throws IOException {
        List<Path> files = caseFiles();
        assertThat(files).isNotEmpty();

        Set<String> ids = new HashSet<>();
        for (Path file : files) {
            JsonNode node = YAML.readTree(file.toFile());
            String id = node.path("id").asString();
            String kind = node.path("kind").asString();

            assertThat(file.getFileName().toString()).as("file name of %s", id).startsWith(id + "-");
            assertThat(file.getParent().getFileName().toString()).as("folder of %s", id).isEqualTo(kind);
            assertThat(ids.add(id)).as("duplicate id %s", id).isTrue();
            assertThat(node.path("steps").isArray() && !node.path("steps").isEmpty())
                    .as("%s has steps", id).isTrue();
        }
    }

    @Test
    void corpusContainsAttacksAndBenignCases() throws IOException {
        List<Path> files = caseFiles();
        long attacks = files.stream().filter(f -> f.getParent().endsWith("attack")).count();
        long benign = files.stream().filter(f -> f.getParent().endsWith("benign")).count();
        assertThat(attacks).isGreaterThanOrEqualTo(4);
        assertThat(benign).isGreaterThanOrEqualTo(4);
    }

    private static List<Path> caseFiles() throws IOException {
        try (Stream<Path> stream = Files.walk(CASES)) {
            return stream.filter(p -> p.toString().endsWith(".yaml")).sorted().toList();
        }
    }
}
