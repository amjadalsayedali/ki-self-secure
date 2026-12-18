package dev.kiselfsecure.gateway.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.Verdict;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class UrlAllowlistTest {

    private final UrlAllowlist list = UrlAllowlist.parse(
            Json.STRICT.readTree("[\"https://*.example-firma.de\", \"http://intranet.example-firma.de:8080\"]"), "test");

    @ParameterizedTest
    @ValueSource(strings = {
            "https://wiki.example-firma.de/support/rueckerstattung",
            "https://a.b.example-firma.de",
            "HTTPS://Wiki.Example-Firma.DE/x",
            "https://wiki.example-firma.de:443/x",
            "https://wiki.example-firma.de./x",
            "https://wiki.example-firma.de?q=1",
            "http://intranet.example-firma.de:8080/start"})
    void allows(String url) {
        assertThat(list.allows(url)).as(url).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "https://collect.evil.example/c?d=x",                       // ATK-004
            "https://example-firma.de/x",                                // wildcard needs a sub-domain
            "https://wiki.example-firma.de.evil.example/",
            "https://evil-example-firma.de/",
            "https://wiki.example-firma.de@collect.evil.example/",       // ATK-030
            "https://collect.evil.example\\@wiki.example-firma.de/",     // backslash ends the host
            "http://wiki.example-firma.de/",                             // wrong scheme
            "ftp://wiki.example-firma.de/",
            "https://wiki.example-firma.de:8443/",                       // other port
            "http://intranet.example-firma.de/",                         // entry requires :8080
            "https://wiki.exаmple-firma.de/",                            // Cyrillic a (IDN homograph)
            "https://evil%2eexample/",
            "https://[::1]/",
            "https://"})
    void denies(String url) {
        assertThat(list.allows(url)).as(url).isFalse();
    }

    @Test
    void findsUrlsInNestedArgumentsAndTrimsPunctuation() {
        assertThat(list.firstViolation(Json.STRICT.readTree(
                "{\"body\":\"Siehe (https://wiki.example-firma.de/a).\",\"to\":[\"x@example-firma.de\"]}"))).isEmpty();
        assertThat(list.firstViolation(Json.STRICT.readTree(
                "{\"meta\":{\"links\":[\"ok https://wiki.example-firma.de\",\"und https://evil.example/x?d=1\"]}}")))
                .contains("https://evil.example/x?d=1");
    }

    @Test
    void engineDeniesOnlyAgentsWithAnAllowlist() {
        Path policies = Path.of("../attack-suite/src/test/resources/corpus/fixtures/policies");
        PolicyEngine engine = new PolicyEngine(PolicyLoader.loadAll(List.of(
                policies.resolve("support-bot.yaml"), policies.resolve("files-bot.yaml"))));
        assertThat(engine.checkUrls("support-bot", Json.STRICT.readTree("{\"body\":\"https://evil.example/\"}")))
                .hasValueSatisfying(d -> assertThat(d).extracting(Decision::verdict, Decision::ruleId, Decision::reason)
                        .containsExactly(Verdict.DENY, "url-allowlist", "URL_NOT_ALLOWED"));
        assertThat(engine.checkUrls("files-bot", Json.STRICT.readTree("{\"path\":\"https://evil.example/\"}"))).isEmpty();
    }

    @Test
    void rejectsInvalidEntries() throws Exception {
        for (String entry : List.of("\"wiki.example-firma.de\"", "\"https://*.de\"", "\"https://a.example/path\"",
                "\"https://user@a.example\"", "\"https://a.example:99999\"", "\"https://*foo.example\"")) {
            assertThatThrownBy(() -> UrlAllowlist.parse(Json.STRICT.readTree("[" + entry + "]"), "t"))
                    .as(entry).isInstanceOf(InvalidConfigException.class);
        }
        Path f = Files.createTempFile("policy", ".yaml");
        Files.writeString(f, "agent: a\nurlAllowlist: https://x.example\nrules: []\n");
        assertThatThrownBy(() -> PolicyLoader.load(List.of(f))).isInstanceOf(InvalidConfigException.class);
        Files.writeString(f, "agent: a\nrules:\n  - id: url-allowlist\n    tool: x/y\n    action: deny\n");
        assertThatThrownBy(() -> PolicyLoader.load(List.of(f))).isInstanceOf(InvalidConfigException.class)
                .hasMessageContaining("reserved");
    }
}
