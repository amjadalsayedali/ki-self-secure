package dev.kiselfsecure.gateway.inspection;

/** Finds sensitive data in a string. Implementations use RE2J only (linear time, ADR-001). */
public interface Detector {

    /** Reason code for audit and error messages (architektur.md §5.6). */
    String reason();

    boolean matches(String text);
}
