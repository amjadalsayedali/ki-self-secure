package dev.kiselfsecure.gateway.pinning;

import dev.kiselfsecure.gateway.pipeline.CallContext;
import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.InspectionStage;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.upstream.Upstream;
import dev.kiselfsecure.gateway.upstream.UpstreamRegistry;
import org.springframework.stereotype.Component;

/** S2: the tool the agent calls must be pinned and unchanged right now (Rug Pull, ATK-008 to ATK-011). */
@Component
public class PinningStage implements InspectionStage {

    private final ToolCatalog catalog;
    private final PinStore pins;
    private final UpstreamRegistry upstreams;

    public PinningStage(ToolCatalog catalog, PinStore pins, UpstreamRegistry upstreams) {
        this.catalog = catalog;
        this.pins = pins;
        this.upstreams = upstreams;
    }

    @Override
    public StageId id() {
        return StageId.PINNING;
    }

    @Override
    public Decision onRequest(CallContext ctx) {
        Upstream upstream = upstreams.find(ctx.upstream()).orElseThrow();
        // Throws if the list cannot be fetched; the pipeline turns that into DENY STAGE_ERROR.
        ToolCatalog.Snapshot snapshot = catalog.current(upstream);
        ToolCatalog.Entry entry = snapshot.tools().get(ctx.toolName());
        if (entry == null) {
            return Decision.deny(StageId.PINNING, null,
                    pins.isPinned(ctx.upstream(), ctx.toolName()) ? "PIN_MISMATCH" : "PIN_MISSING");
        }
        return switch (pins.check(ctx.upstream(), entry.tool(), entry.fingerprint())) {
            case OK -> Decision.allow(StageId.PINNING);
            case MISSING -> Decision.deny(StageId.PINNING, null, "PIN_MISSING");
            case MISMATCH -> Decision.deny(StageId.PINNING, null, "PIN_MISMATCH");
            case SUSPICIOUS -> Decision.deny(StageId.PINNING, null, "TOOL_DESCRIPTION_SUSPICIOUS");
        };
    }
}
