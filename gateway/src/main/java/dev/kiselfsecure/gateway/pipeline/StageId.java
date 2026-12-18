package dev.kiselfsecure.gateway.pipeline;

/**
 * Where a decision was made. POLICY, PINNING and INSPECTION are inspection stages
 * (architektur.md §5.2); the others mark decisions outside the stage pipeline.
 */
public enum StageId {
    POLICY, PINNING, INSPECTION, PROTOCOL, UPSTREAM, AUDIT, PIPELINE
}
