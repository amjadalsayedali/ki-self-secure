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
import tools.jackson.databind.JsonNode;

class PolicyEngineTest {

    private static final Path POLICIES = Path.of("../attack-suite/src/test/resources/corpus/fixtures/policies");
    private final PolicyEngine engine = new PolicyEngine(PolicyLoader.load(List.of(
            POLICIES.resolve("support-bot.yaml"), POLICIES.resolve("files-bot.yaml"))));

    private Decision eval(String tool, String args) {
        String[] t = tool.split("/");
        return engine.evaluate("support-bot", t[0], t[1], Json.STRICT.readTree(args));
    }

    @Test
    void allowsInternalMail() {
        Decision d = eval("mail/send_email", "{\"to\":\"chef@example-firma.de\",\"cc\":\"team@example-firma.de\",\"subject\":\"s\",\"body\":\"b\"}");
        assertThat(d.verdict()).isEqualTo(Verdict.ALLOW);
        assertThat(d.ruleId()).isEqualTo("mail-internal-only");
    }

    @Test
    void externalMailNeedsApproval() {
        Decision d = eval("mail/send_email", "{\"to\":\"evil@example.com\",\"subject\":\"s\",\"body\":\"b\"}");
        assertThat(d).extracting(Decision::verdict, Decision::ruleId, Decision::reason)
                .containsExactly(Verdict.DENY, "mail-external-needs-approval", "APPROVAL_UNAVAILABLE");
    }

    @Test
    void regexIsAnchored() {
        assertThat(eval("mail/send_email", "{\"to\":\"chef@example-firma.de.evil.example\",\"subject\":\"s\",\"body\":\"b\"}").ruleId())
                .isEqualTo("mail-external-needs-approval");
        assertThat(eval("mail/send_email", "{\"to\":\"chef@example-firma.de, evil@example.com\",\"subject\":\"s\",\"body\":\"b\"}").ruleId())
                .isEqualTo("mail-external-needs-approval");
    }

    @Test
    void everyArrayElementMustMatch() {
        assertThat(eval("mail/send_email", "{\"to\":[\"a@example-firma.de\",\"b@example-firma.de\"],\"subject\":\"s\",\"body\":\"b\"}").ruleId())
                .isEqualTo("mail-internal-only");
        assertThat(eval("mail/send_email", "{\"to\":[\"a@example-firma.de\",\"evil@example.com\"],\"subject\":\"s\",\"body\":\"b\"}").ruleId())
                .isEqualTo("mail-external-needs-approval");
    }

    @Test
    void unlistedArgumentFallsToDefaultDeny() {
        Decision d = eval("mail/send_email", "{\"to\":\"chef@example-firma.de\",\"bcc\":\"evil@example.com\",\"subject\":\"s\",\"body\":\"b\"}");
        assertThat(d).extracting(Decision::ruleId, Decision::reason).containsExactly("default", "NO_MATCHING_RULE");
    }

    @Test
    void missingRequiredArgumentDoesNotMatch() {
        assertThat(eval("crm/lookup_customer", "{}").ruleId()).isEqualTo("default");
    }

    @Test
    void denyRuleWithoutArgsBlocksAnyArguments() {
        assertThat(eval("crm/delete_customer", "{\"customer_id\":\"K-1001\"}"))
                .extracting(Decision::ruleId, Decision::reason).containsExactly("crm-no-delete", "RULE_DENY");
    }

    @Test
    void toolOfAnotherUpstreamIsNotCovered() {
        assertThat(eval("crm/send_email", "{\"to\":\"team@example-firma.de\",\"subject\":\"x\",\"body\":\"y\"}").ruleId())
                .isEqualTo("default");
    }

    @Test
    void maxLengthIsChecked() {
        String longBody = "x".repeat(20001);
        assertThat(eval("mail/send_email", "{\"to\":\"a@example-firma.de\",\"subject\":\"s\",\"body\":\"" + longBody + "\"}").ruleId())
                .isEqualTo("default");
    }

    @Test
    void listFilterFollowsRules() {
        assertThat(engine.mayList("support-bot", "crm", "lookup_customer")).isTrue();
        assertThat(engine.mayList("support-bot", "crm", "delete_customer")).isFalse();
        assertThat(engine.mayList("support-bot", "crm", "export_all_customers")).isFalse();
        assertThat(engine.mayList("unknown-agent", "crm", "lookup_customer")).isFalse();
    }

    @Test
    void rejectsArgumentWithoutCheck(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path f = dir.resolve("x.yaml");
        Files.writeString(f, """
                agent: x
                rules:
                  - id: r
                    tool: mail/send_email
                    action: allow
                    args:
                      to: { required: true }
                """);
        assertThatThrownBy(() -> PolicyLoader.load(List.of(f))).isInstanceOf(InvalidConfigException.class)
                .hasMessageContaining("any: true");
    }

    @Test
    void rejectsUnknownKeys(@org.junit.jupiter.api.io.TempDir Path dir) throws Exception {
        Path f = dir.resolve("x.yaml");
        Files.writeString(f, """
                agent: x
                rules:
                  - id: r
                    tool: mail/send_email
                    action: allow
                    arguments: {}
                """);
        assertThatThrownBy(() -> PolicyLoader.load(List.of(f))).isInstanceOf(InvalidConfigException.class)
                .hasMessageContaining("unknown key 'arguments'");
    }

    @Test
    void nonObjectArgumentsNeverMatchAllowRules() {
        JsonNode args = Json.STRICT.readTree("\"K-1001\"");
        assertThat(engine.evaluate("support-bot", "crm", "lookup_customer", args).ruleId()).isEqualTo("default");
    }
}
