package dev.kiselfsecure.gateway.pipeline;

/** Ordered from least to most strict. */
public enum Verdict {
    ALLOW, REDACT, REQUIRE_APPROVAL, DENY
}
