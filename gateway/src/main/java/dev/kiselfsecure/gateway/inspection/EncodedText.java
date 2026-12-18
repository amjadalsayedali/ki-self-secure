package dev.kiselfsecure.gateway.inspection;

import com.google.re2j.Matcher;
import com.google.re2j.Pattern;
import java.nio.ByteBuffer;
import java.nio.charset.CharacterCodingException;
import java.nio.charset.CodingErrorAction;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.List;

/**
 * Finds Base64 runs (standard or URL-safe alphabet, padding optional) and decodes those that hold
 * readable UTF-8 text, so detectors also see encoded values (ATK-007). Binary data such as images
 * or hashes does not decode to readable text and is left alone.
 */
final class EncodedText {

    /** Shorter runs cannot hold an IBAN (15+ characters) or a secret; they are mostly plain words. */
    static final int MIN_RUN = 16;

    /** Base64 inside Base64 is followed this many levels deep. */
    static final int MAX_DEPTH = 2;

    private static final Pattern RUN = Pattern.compile("[A-Za-z0-9+/_-]{" + MIN_RUN + ",}={0,2}");

    record Decoded(Detector.Span span, String text) {}

    private EncodedText() {}

    static List<Decoded> decode(String text) {
        List<Decoded> out = new ArrayList<>();
        Matcher m = RUN.matcher(text);
        while (m.find()) {
            String readable = readable(m.group());
            if (readable != null) {
                out.add(new Decoded(new Detector.Span(m.start(), m.end()), readable));
            }
        }
        return out;
    }

    /** Whether {@code text}, or text Base64-encoded in it, holds a finding of {@code detector}. */
    static boolean contains(Detector detector, String text, int depth) {
        if (detector.matches(text)) {
            return true;
        }
        if (depth >= MAX_DEPTH) {
            return false;
        }
        for (Decoded d : decode(text)) {
            if (contains(detector, d.text(), depth + 1)) {
                return true;
            }
        }
        return false;
    }

    private static String readable(String run) {
        String b64 = run.replace('-', '+').replace('_', '/');
        int end = b64.length();
        while (end > 0 && b64.charAt(end - 1) == '=') {
            end--;
        }
        b64 = b64.substring(0, end);
        if (b64.length() % 4 == 1) {
            return null;
        }
        byte[] bytes;
        try {
            bytes = Base64.getDecoder().decode(b64 + "==".substring(0, (4 - b64.length() % 4) % 4));
        } catch (IllegalArgumentException e) {
            return null;
        }
        String decoded;
        try {
            decoded = StandardCharsets.UTF_8.newDecoder()
                    .onMalformedInput(CodingErrorAction.REPORT)
                    .onUnmappableCharacter(CodingErrorAction.REPORT)
                    .decode(ByteBuffer.wrap(bytes)).toString();
        } catch (CharacterCodingException e) {
            return null;
        }
        for (int i = 0; i < decoded.length(); i++) {
            char c = decoded.charAt(i);
            if (Character.isISOControl(c) && c != '\n' && c != '\r' && c != '\t') {
                return null;
            }
        }
        return decoded;
    }
}
