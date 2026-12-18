package dev.kiselfsecure.gateway.inspection;

import com.google.re2j.Pattern;
import java.util.List;

/**
 * API keys, tokens and private keys (ADR-003 Nr. 6). Encoded variants (Base64, split) are
 * out of scope for the MVP.
 */
public class SecretDetector implements Detector {

    private static final List<Pattern> PATTERNS = List.of(
            // AWS access key id and secret access key
            Pattern.compile("\\b(?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16}\\b"),
            Pattern.compile("(?i)aws_?secret_?access_?key\\s*[=:]\\s*['\"]?[A-Za-z0-9/+=]{40}"),
            // GitHub tokens
            Pattern.compile("\\bgh[pousr]_[A-Za-z0-9]{36,255}\\b"),
            Pattern.compile("\\bgithub_pat_[A-Za-z0-9_]{22,255}\\b"),
            // OpenAI / Anthropic style keys
            Pattern.compile("\\bsk-(?:ant-|proj-)?[A-Za-z0-9_-]{20,}"),
            // Slack tokens
            Pattern.compile("\\bxox[abposr]-[A-Za-z0-9-]{10,}"),
            // PEM private keys
            Pattern.compile("-----BEGIN (?:[A-Z]+ )*PRIVATE KEY-----"));

    @Override
    public String reason() {
        return "SECRET_DETECTED";
    }

    @Override
    public boolean matches(String text) {
        for (Pattern p : PATTERNS) {
            if (p.matcher(text).find()) {
                return true;
            }
        }
        return false;
    }
}
