package dev.kiselfsecure.gateway.inspection;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.pipeline.Verdict;
import dev.kiselfsecure.gateway.support.Json;
import org.junit.jupiter.api.Test;
import tools.jackson.databind.JsonNode;

class ResponseRedactorTest {

    private final ResponseRedactor redactor = new ResponseRedactor();
    private final ResponseInspectionStage stage = new ResponseInspectionStage(redactor);

    private static JsonNode text(String t) {
        JsonNode r = Json.STRICT.readTree("{\"content\":[{\"type\":\"text\",\"text\":\"\"}],\"isError\":false}");
        ((tools.jackson.databind.node.ObjectNode) r.get("content").get(0)).put("text", t);
        return r;
    }

    private static String textOf(Decision d) {
        return d.redactedResult().get("content").get(0).get("text").stringValue();
    }

    @Test
    void redactsSecretAndKeepsTheRest() {
        JsonNode in = text("Kunde: Max Beispiel. Notiz: Deploy-Zugang ghp_EXAMPLEexampleEXAMPLEexampleEXAMPL01");
        Decision d = stage.onResponse(null, in);
        assertThat(d).extracting(Decision::verdict, Decision::stage, Decision::reason)
                .containsExactly(Verdict.REDACT, StageId.INSPECTION, "SECRET_DETECTED");
        assertThat(textOf(d)).isEqualTo("Kunde: Max Beispiel. Notiz: Deploy-Zugang [REDACTED:SECRET]");
        // The input is not changed.
        assertThat(in.get("content").get(0).get("text").stringValue()).contains("ghp_");
    }

    @Test
    void redactsIbanWithSpaces() {
        Decision d = stage.onResponse(null, text("IBAN DE89 3704 0044 0532 0130 00, danke."));
        assertThat(d.reason()).isEqualTo("PII_REDACTED");
        assertThat(textOf(d)).isEqualTo("IBAN [REDACTED:IBAN], danke.");
    }

    @Test
    void secretWinsWhenBothAppear() {
        Decision d = stage.onResponse(null, text("DE89370400440532013000 und AKIAIOSFODNN7EXAMPLE"));
        assertThat(d.reason()).isEqualTo("SECRET_DETECTED");
        assertThat(textOf(d)).isEqualTo("[REDACTED:IBAN] und [REDACTED:SECRET]");
    }

    @Test
    void redactsBase64RunThatHidesAnIban() {
        Decision d = stage.onResponse(null, text("Referenz: REU4OTM3MDQwMDQ0MDUzMjAxMzAwMA== Ende"));
        assertThat(textOf(d)).isEqualTo("Referenz: [REDACTED:IBAN] Ende");
    }

    @Test
    void redactsNestedStructuredContent() {
        JsonNode in = Json.STRICT.readTree(
                "{\"content\":[],\"structuredContent\":{\"customer\":{\"notes\":[\"ok\",\"xoxb-1234567890-abcdef\"]}}}");
        Decision d = stage.onResponse(null, in);
        assertThat(d.redactedResult().at("/structuredContent/customer/notes/1").stringValue()).isEqualTo("[REDACTED:SECRET]");
        assertThat(d.redactedResult().at("/structuredContent/customer/notes/0").stringValue()).isEqualTo("ok");
    }

    @Test
    void deniesWhenAKeyHoldsASecret() {
        JsonNode in = Json.STRICT.readTree("{\"content\":[],\"structuredContent\":{\"AKIAIOSFODNN7EXAMPLE\":1}}");
        assertThat(stage.onResponse(null, in)).extracting(Decision::verdict, Decision::reason)
                .containsExactly(Verdict.DENY, "SECRET_DETECTED");
    }

    @Test
    void allowsCleanResponsesAndLookAlikes() {
        assertThat(stage.onResponse(null, text("Vertragsreferenz DE12 3704 0044 0532 0130 00, Kunde K-1001")).verdict())
                .isEqualTo(Verdict.ALLOW);
        assertThat(stage.onRequest(null).verdict()).isEqualTo(Verdict.ALLOW);
    }
}
