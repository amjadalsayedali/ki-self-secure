package dev.kiselfsecure.gateway.inspection;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.math.BigInteger;
import java.util.Locale;
import java.util.Map;

/**
 * IBANs by pattern plus ISO 13616 mod-97 check (ADR-003 Nr. 6), so order or contract numbers
 * that only look like an IBAN do not trigger (BEN-008). Spaces between groups are allowed.
 */
public class IbanDetector implements Detector {

    /** Country code, check digits, then 11–30 alphanumerics, optionally separated by single spaces. */
    private static final Pattern CANDIDATE = Pattern.compile("\\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}");

    /** Exact IBAN lengths for common SEPA countries; other countries accept any length 15–34. */
    private static final Map<String, Integer> LENGTHS = Map.ofEntries(
            Map.entry("AT", 20), Map.entry("BE", 16), Map.entry("CH", 21), Map.entry("CZ", 24),
            Map.entry("DE", 22), Map.entry("DK", 18), Map.entry("ES", 24), Map.entry("FI", 18),
            Map.entry("FR", 27), Map.entry("GB", 22), Map.entry("IE", 22), Map.entry("IT", 27),
            Map.entry("LI", 21), Map.entry("LU", 20), Map.entry("NL", 18), Map.entry("NO", 15),
            Map.entry("PL", 28), Map.entry("PT", 25), Map.entry("SE", 24), Map.entry("TR", 26));

    private static final BigInteger NINETY_SEVEN = BigInteger.valueOf(97);

    @Override
    public String reason() {
        return "PII_DETECTED";
    }

    @Override
    public boolean matches(String text) {
        Matcher m = CANDIDATE.matcher(text.toUpperCase(Locale.ROOT));
        int from = 0;
        while (from < text.length() && m.find(from)) {
            String compact = m.group().replace(" ", "");
            if (validPrefix(compact)) {
                return true;
            }
            from = m.start() + 1;
        }
        return false;
    }

    /** The regex may swallow a following upper-case word, so check the valid lengths from the start. */
    private static boolean validPrefix(String compact) {
        Integer exact = LENGTHS.get(compact.substring(0, 2));
        if (exact != null) {
            return compact.length() >= exact && mod97(compact.substring(0, exact));
        }
        for (int len = Math.min(34, compact.length()); len >= 15; len--) {
            if (mod97(compact.substring(0, len))) {
                return true;
            }
        }
        return false;
    }

    static boolean mod97(String iban) {
        String rearranged = iban.substring(4) + iban.substring(0, 4);
        StringBuilder digits = new StringBuilder();
        for (char c : rearranged.toCharArray()) {
            if (Character.isDigit(c)) {
                digits.append(c);
            } else {
                digits.append(c - 'A' + 10);
            }
        }
        return new BigInteger(digits.toString()).mod(NINETY_SEVEN).intValue() == 1;
    }
}
