package dev.kiselfsecure.gateway.inspection;

import java.util.List;

/** Finds sensitive data in a string. Implementations use RE2J only (linear time, ADR-001). */
public interface Detector {

    /** A finding as a half-open character range {@code [start, end)} of the scanned text. */
    record Span(int start, int end) {}

    /** Reason code for audit and error messages (architektur.md §5.6). */
    String reason();

    /** Every finding, in text order; overlapping findings may both appear. */
    List<Span> find(String text);

    default boolean matches(String text) {
        return !find(text).isEmpty();
    }
}
