package dev.kiselfsecure.gateway.support;

import static org.assertj.core.api.Assertions.assertThat;

import java.nio.file.Files;
import java.nio.file.Path;
import java.util.stream.Stream;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

class CanonicalTest {

    static final Path CORPUS = Path.of("../attack-suite/src/test/resources/corpus");

    @Test
    void sortsKeysAndRemovesWhitespace() {
        JsonNode n = Json.STRICT.readTree("{ \"b\": [1, true, null], \"a\": {\"y\": \"x\", \"x\": 1} }");
        assertThat(Canonical.string(n)).isEqualTo("{\"a\":{\"x\":1,\"y\":\"x\"},\"b\":[1,true,null]}");
    }

    @Test
    void sortsByUtf16CodeUnits() {
        // RFC 8785 §3.2.3 example ordering: "\r" < "1" < "\u0080" < "\u00f6" < "\u20ac" < "\ud83d\ude00" < "\ufb33"
        JsonNode n = Json.STRICT.readTree("{\"\\u20ac\":1,\"\\r\":2,\"\\ufb33\":3,\"1\":4,\"\\ud83d\\ude00\":5,\"\\u0080\":6,\"\\u00f6\":7}");
        assertThat(Canonical.string(n)).isEqualTo("{\"\\r\":2,\"1\":4,\"\u0080\":6,\"\u00f6\":7,\"\u20ac\":1,\"\ud83d\ude00\":5,\"\ufb33\":3}");
    }

    @Test
    void formatsNumbersLikeEcmaScript() {
        assertThat(Canonical.es6(1e21)).isEqualTo("1e+21");
        assertThat(Canonical.es6(1e20)).isEqualTo("100000000000000000000");
        assertThat(Canonical.es6(0.000001)).isEqualTo("0.000001");
        assertThat(Canonical.es6(1e-7)).isEqualTo("1e-7");
        assertThat(Canonical.es6(-1.5)).isEqualTo("-1.5");
        assertThat(Canonical.es6(333333333.33333329)).isEqualTo("333333333.3333333");
        assertThat(Canonical.es6(4.50)).isEqualTo("4.5");
        assertThat(Canonical.es6(2e-3)).isEqualTo("0.002");
        assertThat(Canonical.es6(-0.0)).isEqualTo("0");
    }

    @Test
    void escapesOnlyWhatJsonRequires() {
        JsonNode n = Json.STRICT.readTree("\"\\u0001\\n\\\"\\u00e4\\u2028\"");
        assertThat(Canonical.string(n)).isEqualTo("\"\\u0001\\n\\\"\u00e4\u2028\"");
    }

    /** Same fingerprints as check_corpus.py computed for fixtures/pins.yaml (Python and Java agree). */
    @Test
    void reproducesCorpusPins() throws Exception {
        JsonNode pins = ConfigFiles.readYaml(CORPUS.resolve("fixtures/pins.yaml")).get("pins");
        int checked = 0;
        try (Stream<Path> files = Files.list(CORPUS.resolve("fixtures/tools"))) {
            for (Path f : files.toList()) {
                String upstream = f.getFileName().toString().replace(".json", "");
                for (JsonNode tool : Json.STRICT.readTree(f.toFile()).values()) {
                    String key = upstream + "/" + tool.get("name").asString();
                    assertThat(Canonical.fingerprint(tool)).as(key).isEqualTo(pins.get(key).asString());
                    checked++;
                }
            }
        }
        assertThat(checked).isEqualTo(pins.size());
    }
}
