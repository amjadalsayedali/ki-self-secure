package dev.kiselfsecure.gateway.audit;

import java.util.List;
import java.util.Optional;
import java.util.function.Function;

/** Storage for the chain. Implementations serialize appends so seq stays gap-free. */
public interface AuditStore {

    /**
     * Runs {@code build} with the current head while holding the append lock, then stores the
     * returned entry in the same transaction.
     */
    AuditEntry append(Function<Optional<AuditEntry>, AuditEntry> build, String argsSummaryJson);

    List<AuditEntry> readAll();

    List<AuditEntry> readAfter(long seq);
}
