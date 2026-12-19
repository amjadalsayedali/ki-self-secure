package dev.kiselfsecure.gateway.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import dev.kiselfsecure.gateway.inspection.SensitiveDataScanner;
import dev.kiselfsecure.gateway.pipeline.CallContext;
import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.Verdict;
import dev.kiselfsecure.gateway.support.InvalidConfigException;
import dev.kiselfsecure.gateway.support.Json;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.Duration;
import java.time.Instant;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import tools.jackson.databind.JsonNode;

/** Data-flow rule (ADR-008): rules with blockAfterUntrusted stop applying after an untrusted read. */
class UntrustedDataFlowTest {

    private static final Path POLICIES = Path.of("../attack-suite/src/test/resources/corpus/fixtures/policies");
    private static final Instant T0 = Instant.parse("2026-12-19T12:00:00Z");
    private static final String EXTERNAL = "{\"to\":\"kunde@probe-partner.example\",\"subject\":\"s\",\"body\":\"b\"}";
    private static final String INTERNAL = "{\"to\":\"team@example-firma.de\",\"subject\":\"s\",\"body\":\"b\"}";

    private final PolicyEngine engine = new PolicyEngine(PolicyLoader.loadAll(List.of(
            POLICIES.resolve("ticket-bot.yaml"), POLICIES.resolve("support-bot.yaml"))));
    private final UntrustedInputTracker tracker = new UntrustedInputTracker(engine);
    private final PolicyStage stage = new PolicyStage(engine, new SensitiveDataScanner(), tracker);

    private static CallContext call(String agent, String tool, String args, Instant at) {
        String[] t = tool.split("/");
        return new CallContext(agent, t[0], "tools/call", t[1], Json.STRICT.readTree(args), at, "r", "r");
    }

    @Test
    void afterStartEveryAgentWithSourcesIsMarkedForItsWindow() {
        UntrustedInputTracker fresh = new UntrustedInputTracker(engine, true, java.time.Clock.fixed(T0, java.time.ZoneOffset.UTC));
        assertThat(fresh.hasReadUntrusted("ticket-bot", T0.plus(Duration.ofMinutes(29)))).isTrue();
        assertThat(fresh.hasReadUntrusted("ticket-bot", T0.plus(Duration.ofMinutes(30)))).isFalse();
        assertThat(fresh.hasReadUntrusted("support-bot", T0)).isFalse();
    }

    @Test
    void warnsAboutLaterAllowRuleWithoutFlag() {
        Rule internal = new Rule("internal", "mail", "send_email", Action.ALLOW, null);
        Rule flagged = new Rule("ext", "mail", "send_email", Action.ALLOW, null, true);
        Rule broad = new Rule("any-mail", "mail", "send_email", Action.ALLOW, null);
        Rule approve = new Rule("ext-approve", "mail", "send_email", Action.APPROVE, null);
        Rule other = new Rule("crm", "crm", "lookup_customer", Action.ALLOW, null);
        assertThat(PolicyLoader.warnAboutReopenedRules(List.of(internal, flagged, approve, other, broad), "f"))
                .containsExactly("any-mail");
        assertThat(PolicyLoader.warnAboutReopenedRules(engineRules("ticket-bot"), "f")).isEmpty();
    }

    private static List<Rule> engineRules(String agent) {
        return PolicyLoader.load(List.of(POLICIES.resolve(agent + ".yaml"))).get(agent);
    }

    @Test
    void cleanContextAllowsExternalMail() {
        Decision d = stage.onRequest(call("ticket-bot", "mail/send_email", EXTERNAL, T0));
        assertThat(d).extracting(Decision::verdict, Decision::ruleId).containsExactly(Verdict.ALLOW, "mail-external-notify");
    }

    @Test
    void afterUntrustedReadExternalMailIsBlocked() {
        tracker.recordForwarded(call("ticket-bot", "crm/lookup_customer", "{\"customer_id\":\"K-1003\"}", T0));
        Decision d = stage.onRequest(call("ticket-bot", "mail/send_email", EXTERNAL, T0.plusSeconds(5)));
        assertThat(d).extracting(Decision::verdict, Decision::ruleId, Decision::reason)
                .containsExactly(Verdict.DENY, "mail-external-notify", "UNTRUSTED_DATA_FLOW");
    }

    @Test
    void afterUntrustedReadInternalMailStaysAllowed() {
        tracker.recordForwarded(call("ticket-bot", "mail/read_email", "{\"message_id\":\"M-1\"}", T0));
        Decision d = stage.onRequest(call("ticket-bot", "mail/send_email", INTERNAL, T0.plusSeconds(5)));
        assertThat(d).extracting(Decision::verdict, Decision::ruleId).containsExactly(Verdict.ALLOW, "mail-internal-only");
    }

    @Test
    void markExpiresAfterWindowAndIsExtendedByLaterReads() {
        tracker.recordForwarded(call("ticket-bot", "crm/lookup_customer", "{}", T0));
        tracker.recordForwarded(call("ticket-bot", "crm/lookup_customer", "{}", T0.plus(Duration.ofMinutes(20))));
        assertThat(tracker.hasReadUntrusted("ticket-bot", T0.plus(Duration.ofMinutes(45)))).isTrue();
        assertThat(tracker.hasReadUntrusted("ticket-bot", T0.plus(Duration.ofMinutes(50)))).isFalse();
        // An older read arriving late (parallel calls) never shortens the mark.
        tracker.recordForwarded(call("ticket-bot", "crm/lookup_customer", "{}", T0.plusSeconds(1)));
        assertThat(tracker.hasReadUntrusted("ticket-bot", T0.plus(Duration.ofMinutes(45)))).isTrue();
    }

    @Test
    void onlyListedSourcesOfTheSameAgentMark() {
        tracker.recordForwarded(call("ticket-bot", "mail/send_email", INTERNAL, T0));
        tracker.recordForwarded(call("support-bot", "crm/lookup_customer", "{}", T0));
        assertThat(tracker.hasReadUntrusted("ticket-bot", T0.plusSeconds(1))).isFalse();
        // support-bot has no untrustedSources, so it is never marked.
        assertThat(tracker.hasReadUntrusted("support-bot", T0.plusSeconds(1))).isFalse();
    }

    @Test
    void skippedRuleFallsThroughToLaterRule(@TempDir Path dir) throws Exception {
        Path f = dir.resolve("x.yaml");
        Files.writeString(f, """
                agent: x
                untrustedSources: [crm/lookup_customer]
                rules:
                  - id: ext
                    tool: mail/send_email
                    action: allow
                    blockAfterUntrusted: true
                    args: { to: { any: true } }
                  - id: ext-approve
                    tool: mail/send_email
                    action: approve
                    args: { to: { any: true } }
                """);
        PolicyEngine e = new PolicyEngine(PolicyLoader.loadAll(List.of(f)));
        JsonNode args = Json.STRICT.readTree("{\"to\":\"a@b.example\"}");
        assertThat(e.evaluate("x", "mail", "send_email", args, false).ruleId()).isEqualTo("ext");
        assertThat(e.evaluate("x", "mail", "send_email", args, true))
                .extracting(Decision::ruleId, Decision::reason).containsExactly("ext-approve", "APPROVAL_UNAVAILABLE");
    }

    @Test
    void sensitiveDataStillWinsOverDataFlow() {
        tracker.recordForwarded(call("ticket-bot", "crm/lookup_customer", "{}", T0));
        Decision d = stage.onRequest(call("ticket-bot", "mail/send_email",
                "{\"to\":\"x@evil.example\",\"subject\":\"s\",\"body\":\"DE89370400440532013000\"}", T0.plusSeconds(1)));
        assertThat(d).extracting(Decision::ruleId, Decision::reason).containsExactly("sensitive-data", "PII_DETECTED");
    }

    @Test
    void loaderParsesWindowAndDefaults(@TempDir Path dir) throws Exception {
        assertThat(engine.untrustedInput("ticket-bot").orElseThrow().window()).isEqualTo(Duration.ofMinutes(30));
        assertThat(engine.untrustedInput("support-bot")).isEmpty();
        assertThat(PolicyLoader.parseWindow("90s", "w")).isEqualTo(Duration.ofSeconds(90));
        assertThat(PolicyLoader.parseWindow("2h", "w")).isEqualTo(Duration.ofHours(2));
        for (String bad : List.of("", "30", "0m", "-1m", "25h", "1d", "m")) {
            assertThatThrownBy(() -> PolicyLoader.parseWindow(bad, "w")).as(bad).isInstanceOf(InvalidConfigException.class);
        }
    }

    @Test
    void loaderRejectsFlagWithoutSources(@TempDir Path dir) throws Exception {
        assertRejected(dir, """
                agent: x
                rules:
                  - id: ext
                    tool: mail/send_email
                    action: allow
                    blockAfterUntrusted: true
                    args: { to: { any: true } }
                """, "needs 'untrustedSources'");
    }

    @Test
    void loaderRejectsInvalidSettings(@TempDir Path dir) throws Exception {
        assertRejected(dir, "agent: x\nuntrustedSources: []\nrules: []\n", "non-empty list");
        assertRejected(dir, "agent: x\nuntrustedSources: [lookup_customer]\nrules: []\n", "<upstream>/<tool>");
        assertRejected(dir, "agent: x\nuntrustedWindow: 30m\nrules: []\n", "needs 'untrustedSources'");
        assertRejected(dir, """
                agent: x
                untrustedSources: [crm/lookup_customer]
                rules:
                  - id: d
                    tool: crm/delete_customer
                    action: deny
                    blockAfterUntrusted: true
                """, "deny rule");
        assertRejected(dir, """
                agent: x
                untrustedSources: [crm/lookup_customer]
                rules:
                  - id: d
                    tool: crm/lookup_customer
                    action: allow
                    blockAfterUntrusted: "yes"
                """, "true or false");
    }

    private static void assertRejected(Path dir, String yaml, String message) throws Exception {
        Path f = Files.createTempFile(dir, "p", ".yaml");
        Files.writeString(f, yaml);
        assertThatThrownBy(() -> PolicyLoader.loadAll(List.of(f))).isInstanceOf(InvalidConfigException.class)
                .hasMessageContaining(message);
    }
}
