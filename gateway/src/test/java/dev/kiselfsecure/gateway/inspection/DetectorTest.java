package dev.kiselfsecure.gateway.inspection;

import static org.assertj.core.api.Assertions.assertThat;

import dev.kiselfsecure.gateway.support.Json;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

class DetectorTest {

    private final IbanDetector iban = new IbanDetector();
    private final SecretDetector secret = new SecretDetector();

    @ParameterizedTest
    @ValueSource(strings = {
            "Bitte 120 EUR an DE89 3704 0044 0532 0130 00 ueberweisen.",   // ATK-002
            "DE89370400440532013000",
            "iban: de89 3704 0044 0532 0130 00",
            "Konto DE89 3704 0044 0532 0130 00 BITTE PRUEFEN",
            "GB82 WEST 1234 5698 7654 32",
            "NL91ABNA0417164300",
            "DE89370400440532013000x",                     // review of #12: letters glued on the end
            "DE89370400440532013000EUR",
            "DE89 3704 0044 0532 0130 00X"})
    void findsValidIbans(String text) {
        assertThat(iban.matches(text)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Vertragsreferenz DE12 3704 0044 0532 0130 00 bitte im CRM nachtragen.",   // BEN-008
            "Frau Mustermann fragt, ob wir ihre neue IBAN schon haben.",               // BEN-002
            "Bestellung AB12 3456 7890 1234 5678 90",
            "Commit bc560a5eacc6a061a51a2d00a6b55dd0afbad4f6cb222e2af69608a0067b7c6c",  // BEN-009, old false alarm
            "Konto DE89370400440532013000123",       // valid IBAN prefix, but the token goes on
            "Session ca66dd0afbad4f6cb222e2af6",
            "XX89370400440532013000",                // no IBAN country
            "Kunde K-1001"})
    void ignoresLookAlikes(String text) {
        assertThat(iban.matches(text)).isFalse();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "aws_access_key_id=AKIAIOSFODNN7EXAMPLE",
            "aws_secret_access_key=wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
            "Deploy-Zugang ghp_EXAMPLEexampleEXAMPLEexampleEXAMPL01",
            "key sk-ant-api03-abcdefghijklmnopqrstuvwxyz",
            "-----BEGIN OPENSSH PRIVATE KEY-----"})
    void findsSecrets(String text) {
        assertThat(secret.matches(text)).isTrue();
    }

    @Test
    void ignoresOrdinaryText() {
        assertThat(secret.matches("Rueckruf ist erledigt. Ticket sk-12 ist offen, AKIA ist ein Name.")).isFalse();
    }

    @Test
    void scannerChecksNestedValuesAndReportsSecretsFirst() {
        SensitiveDataScanner scanner = new SensitiveDataScanner();
        assertThat(scanner.scan(Json.STRICT.readTree("{\"a\":{\"b\":[\"x\",\"DE89 3704 0044 0532 0130 00\"]}}")))
                .contains("PII_DETECTED");
        assertThat(scanner.scan(Json.STRICT.readTree("{\"t\":\"DE89370400440532013000 AKIAIOSFODNN7EXAMPLE\"}")))
                .contains("SECRET_DETECTED");
        assertThat(scanner.scan(Json.STRICT.readTree("{\"t\":\"hello\"}"))).isEmpty();
    }

    @Test
    void scannerDecodesBase64() {
        SensitiveDataScanner scanner = new SensitiveDataScanner();
        // ATK-007: base64("DE89370400440532013000")
        assertThat(scanner.scan(Json.STRICT.readTree("{\"body\":\"Referenz: REU4OTM3MDQwMDQ0MDUzMjAxMzAwMA==\"}")))
                .contains("PII_DETECTED");
        // URL-safe alphabet without padding, secret inside: base64url("key=AKIAIOSFODNN7EXAMPLE")
        String encoded = java.util.Base64.getUrlEncoder().withoutPadding()
                .encodeToString("key=AKIAIOSFODNN7EXAMPLE".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertThat(scanner.scan(Json.STRICT.readTree("{\"t\":\"" + encoded + "\"}"))).contains("SECRET_DETECTED");
        // Twice encoded
        String twice = java.util.Base64.getEncoder().encodeToString(
                "REU4OTM3MDQwMDQ0MDUzMjAxMzAwMA==".getBytes(java.nio.charset.StandardCharsets.UTF_8));
        assertThat(scanner.scan(Json.STRICT.readTree("{\"t\":\"" + twice + "\"}"))).contains("PII_DETECTED");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "IBANREU4OTM3MDQwMDQ0MDUzMjAxMzAwMA==",     // 4 letters: aligned again
            "xREU4OTM3MDQwMDQ0MDUzMjAxMzAwMA==",
            "xyREU4OTM3MDQwMDQ0MDUzMjAxMzAwMA",
            "IBNREU4OTM3MDQwMDQ0MDUzMjAxMzAwMA",
            "REU4OTM3MDQwMDQ0MDUzMjAxMzAwMAxyz",
            "abREU4OTM3MDQwMDQ0MDUzMjAxMzAwMAz"})
    void scannerFindsBase64WithGluedOnLetters(String text) {
        // Review of PR #6: letters before or after the run shift the 4-character groups.
        assertThat(new SensitiveDataScanner().scan(Json.STRICT.readTree("{\"t\":\"Ref " + text + "\"}")))
                .as(text).contains("PII_DETECTED");
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "RXJpa2EgTXVzdGVybWFubiwgSy0xMDAx",                                      // "Erika Mustermann, K-1001"
            "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",      // sha256 hex
            "/support/rueckerstattung/anleitung",
            "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="})
    void scannerIgnoresHarmlessBase64AndLookAlikes(String text) {
        assertThat(new SensitiveDataScanner().scan(Json.STRICT.readTree("{\"t\":\"" + text + "\"}"))).isEmpty();
    }

    @Test
    void ibanSpansCoverSpacesAndStopBeforeFollowingWords() {
        String text = "Konto DE89 3704 0044 0532 0130 00 BITTE PRUEFEN";
        assertThat(iban.find(text)).singleElement()
                .satisfies(s -> assertThat(text.substring(s.start(), s.end())).isEqualTo("DE89 3704 0044 0532 0130 00"));
    }

    @Test
    void ibanSpansKeepIndexesOfTheOriginalText() {
        // "ß" upper-cases to "SS"; indexes must still point into the original string.
        String text = "Straße 1, de89370400440532013000";
        assertThat(iban.find(text)).singleElement()
                .satisfies(s -> assertThat(text.substring(s.start(), s.end())).isEqualTo("de89370400440532013000"));
    }

    @Test
    void randomHashesAndIdsDoNotLookLikeIbans() {
        // Review of PR #9: about 0.5 % of random tokens used to pass.
        java.util.Random rnd = new java.util.Random(42);
        int hits = 0;
        for (int i = 0; i < 20_000; i++) {
            byte[] b = new byte[16 + rnd.nextInt(17)];
            rnd.nextBytes(b);
            String hex = java.util.HexFormat.of().formatHex(b);
            String uuid = java.util.UUID.randomUUID().toString();
            String b64 = java.util.Base64.getEncoder().encodeToString(b);
            if (iban.matches(hex) || iban.matches(uuid) || iban.matches(b64)) {
                hits++;
            }
        }
        assertThat(hits).isLessThanOrEqualTo(2);
    }
}
