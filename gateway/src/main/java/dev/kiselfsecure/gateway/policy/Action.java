package dev.kiselfsecure.gateway.policy;

/** Rule action (ADR-003). {@code approve} is a DENY with APPROVAL_UNAVAILABLE until approvals exist. */
public enum Action {
    ALLOW, DENY, APPROVE
}
