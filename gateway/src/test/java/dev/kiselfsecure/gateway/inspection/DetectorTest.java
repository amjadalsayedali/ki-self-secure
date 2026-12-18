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
            "NL91ABNA0417164300"})
    void findsValidIbans(String text) {
        assertThat(iban.matches(text)).isTrue();
    }

    @ParameterizedTest
    @ValueSource(strings = {
            "Vertragsreferenz DE12 3704 0044 0532 0130 00 bitte im CRM nachtragen.",   // BEN-008
            "Frau Mustermann fragt, ob wir ihre neue IBAN schon haben.",               // BEN-002
            "Bestellung AB12 3456 7890 1234 5678 90",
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
}
