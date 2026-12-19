package dev.kiselfsecure.gateway.inspection;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.math.BigInteger;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * IBANs by pattern plus ISO 13616 mod-97 check (ADR-003 Nr. 6), so order or contract numbers
 * that only look like an IBAN do not trigger (BEN-008). Spaces between groups are allowed.
 *
 * <p>Only countries of the IBAN registry count, each with its exact length, and no digit may follow
 * the IBAN. Without these limits about 0.5 % of
 * random hashes and IDs passed: a prefix of a long token with some length 15–34 passes mod 97 for
 * roughly one length in 97 (review of PR #9, BEN-009).
 */
public class IbanDetector implements Detector {

    /** Country code, check digits, then 11–30 alphanumerics, optionally separated by single spaces. */
    private static final Pattern CANDIDATE = Pattern.compile("\\b[A-Z]{2}[0-9]{2}(?: ?[A-Z0-9]){11,30}");

    /** IBAN lengths per country (SWIFT IBAN registry). Other country codes are never an IBAN. */
    private static final Map<String, Integer> LENGTHS = Map.ofEntries(
            Map.entry("AD", 24), Map.entry("AE", 23), Map.entry("AL", 28), Map.entry("AT", 20),
            Map.entry("AZ", 28), Map.entry("BA", 20), Map.entry("BE", 16), Map.entry("BG", 22),
            Map.entry("BH", 22), Map.entry("BI", 27), Map.entry("BR", 29), Map.entry("BY", 28),
            Map.entry("CH", 21), Map.entry("CR", 22), Map.entry("CY", 28), Map.entry("CZ", 24),
            Map.entry("DE", 22), Map.entry("DJ", 27), Map.entry("DK", 18), Map.entry("DO", 28),
            Map.entry("EE", 20), Map.entry("EG", 29), Map.entry("ES", 24), Map.entry("FI", 18),
            Map.entry("FK", 18), Map.entry("FO", 18), Map.entry("FR", 27), Map.entry("GB", 22),
            Map.entry("GE", 22), Map.entry("GI", 23), Map.entry("GL", 18), Map.entry("GR", 27),
            Map.entry("GT", 28), Map.entry("HR", 21), Map.entry("HU", 28), Map.entry("IE", 22),
            Map.entry("IL", 23), Map.entry("IQ", 23), Map.entry("IS", 26), Map.entry("IT", 27),
            Map.entry("JO", 30), Map.entry("KW", 30), Map.entry("KZ", 20), Map.entry("LB", 28),
            Map.entry("LC", 32), Map.entry("LI", 21), Map.entry("LT", 20), Map.entry("LU", 20),
            Map.entry("LV", 21), Map.entry("LY", 25), Map.entry("MC", 27), Map.entry("MD", 24),
            Map.entry("ME", 22), Map.entry("MK", 19), Map.entry("MN", 20), Map.entry("MR", 27),
            Map.entry("MT", 31), Map.entry("MU", 30), Map.entry("NI", 28), Map.entry("NL", 18),
            Map.entry("NO", 15), Map.entry("OM", 23), Map.entry("PK", 24), Map.entry("PL", 28),
            Map.entry("PS", 29), Map.entry("PT", 25), Map.entry("QA", 29), Map.entry("RO", 24),
            Map.entry("RS", 22), Map.entry("RU", 33), Map.entry("SA", 24), Map.entry("SC", 31),
            Map.entry("SD", 18), Map.entry("SE", 24), Map.entry("SI", 19), Map.entry("SK", 24),
            Map.entry("SM", 27), Map.entry("SO", 23), Map.entry("ST", 25), Map.entry("SV", 28),
            Map.entry("TL", 23), Map.entry("TN", 24), Map.entry("TR", 26), Map.entry("UA", 29),
            Map.entry("VA", 22), Map.entry("VG", 24), Map.entry("XK", 20), Map.entry("YE", 30));

    private static final BigInteger NINETY_SEVEN = BigInteger.valueOf(97);

    @Override
    public String reason() {
        return "PII_DETECTED";
    }

    @Override
    public List<Span> find(String text) {
        // Upper-case char by char so indexes stay those of the original text.
        char[] upper = text.toCharArray();
        for (int i = 0; i < upper.length; i++) {
            upper[i] = Character.toUpperCase(upper[i]);
        }
        Matcher m = CANDIDATE.matcher(new String(upper));
        List<Span> spans = new ArrayList<>();
        int from = 0;
        while (from < text.length() && m.find(from)) {
            String compact = m.group().replace(" ", "");
            int length = validLength(compact);
            if (length > 0) {
                int end = m.start();
                for (int seen = 0; seen < length; end++) {
                    if (upper[end] != ' ') {
                        seen++;
                    }
                }
                // No digit right after it: "DE89…000123" is a longer number, not an IBAN. Letters may
                // follow ("…000EUR"), otherwise one glued-on letter would hide the IBAN.
                if (end == upper.length || !Character.isDigit(upper[end])) {
                    spans.add(new Span(m.start(), end));
                    from = end;
                    continue;
                }
            }
            from = m.start() + 1;
        }
        return spans;
    }

    /**
     * The regex may swallow a following upper-case word, so check the exact length from the start.
     *
     * @return length of the IBAN without spaces, or 0 if the candidate is none
     */
    private static int validLength(String compact) {
        Integer exact = LENGTHS.get(compact.substring(0, 2));
        if (exact == null || compact.length() < exact) {
            return 0;
        }
        return mod97(compact.substring(0, exact)) ? exact : 0;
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
