package dev.kiselfsecure.gateway.protocol;

import dev.kiselfsecure.gateway.audit.AuditLog;
import dev.kiselfsecure.gateway.audit.AuditRecord;
import dev.kiselfsecure.gateway.audit.AuditRecord.Kind;
import dev.kiselfsecure.gateway.inspection.ResponseInspectionStage;
import dev.kiselfsecure.gateway.pinning.PinStore;
import dev.kiselfsecure.gateway.pinning.ToolCatalog;
import dev.kiselfsecure.gateway.pipeline.CallContext;
import dev.kiselfsecure.gateway.pipeline.Decision;
import dev.kiselfsecure.gateway.pipeline.InspectionPipeline;
import dev.kiselfsecure.gateway.pipeline.StageId;
import dev.kiselfsecure.gateway.pipeline.Verdict;
import dev.kiselfsecure.gateway.policy.PolicyEngine;
import dev.kiselfsecure.gateway.policy.UntrustedInputTracker;
import dev.kiselfsecure.gateway.support.Json;
import dev.kiselfsecure.gateway.upstream.Upstream;
import dev.kiselfsecure.gateway.upstream.UpstreamClient;
import dev.kiselfsecure.gateway.upstream.UpstreamErrorException;
import dev.kiselfsecure.gateway.upstream.UpstreamException;
import dev.kiselfsecure.gateway.upstream.UpstreamRegistry;
import dev.kiselfsecure.gateway.upstream.UpstreamStreamRejectedException;
import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.UUID;
import java.util.function.Function;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Handles one authenticated MCP request (architektur.md §4): parse, check method and headers, then
 * answer {@code server/discover} itself, filter {@code tools/list}, and run {@code tools/call} through
 * the pipeline with the DECISION audit entry written before the upstream is called.
 */
@Component
public class McpDispatcher {

    private static final Logger log = LoggerFactory.getLogger(McpDispatcher.class);

    /** HTTP status and JSON body; body null means no content (202). */
    public record Response(int status, JsonNode body) {}

    private final UpstreamRegistry upstreams;
    private final UpstreamClient client;
    private final ToolCatalog catalog;
    private final PinStore pins;
    private final PolicyEngine policy;
    private final InspectionPipeline pipeline;
    private final AuditLog audit;
    private final UntrustedInputTracker untrusted;

    public McpDispatcher(UpstreamRegistry upstreams, UpstreamClient client, ToolCatalog catalog, PinStore pins,
                         PolicyEngine policy, InspectionPipeline pipeline, AuditLog audit,
                         UntrustedInputTracker untrusted) {
        this.upstreams = upstreams;
        this.client = client;
        this.catalog = catalog;
        this.pins = pins;
        this.policy = policy;
        this.pipeline = pipeline;
        this.audit = audit;
        this.untrusted = untrusted;
    }

    /** @param header lookup by lower-case header name */
    public Response handle(String agentId, String upstreamName, Function<String, String> header, byte[] body) {
        String requestId = UUID.randomUUID().toString();
        Optional<Upstream> upstream = upstreams.find(upstreamName);
        if (upstream.isEmpty()) {
            return new Response(404, JsonRpc.error(null, Mcp.INVALID_REQUEST, "Unknown upstream", null));
        }
        McpRequest req = null;
        try {
            req = RequestParser.parse(body);
            if (req.isNotification()) {
                // Nothing in the firewall reacts to notifications, and none is forwarded.
                return new Response(202, null);
            }
            RequestParser.requireSupported(req);
            RequestParser.validateHeaders(req, header);
            return switch (req.method()) {
                case "server/discover" -> new Response(200, JsonRpc.success(req.id(), discover()));
                case "tools/list" -> listTools(agentId, upstream.get(), req, requestId);
                case "tools/call" -> {
                    RequestParser.validateCall(req);
                    yield callTool(agentId, upstream.get(), req, requestId);
                }
                default -> throw new IllegalStateException("unreachable");
            };
        } catch (RequestParser.IdentifiedException e) {
            auditProtocol(agentId, upstreamName, null, requestId, e.error());
            return new Response(e.error().httpStatus(), JsonRpc.error(e.id(), e.error().code(), e.error().getMessage(), e.error().data()));
        } catch (McpException e) {
            auditProtocol(agentId, upstreamName, req, requestId, e);
            return new Response(e.httpStatus(), JsonRpc.error(req != null ? req.id() : null, e.code(), e.getMessage(), e.data()));
        }
    }

    static ObjectNode discover() {
        ObjectNode r = Json.object();
        r.putArray("supportedVersions").add(Mcp.PROTOCOL_VERSION);
        // Only tools; no listChanged because subscriptions/listen is not offered (architektur.md §4.2).
        r.putObject("capabilities").putObject("tools");
        r.put("instructions", "MCP firewall: tools are filtered by policy, calls are checked and audited.");
        r.put("ttlMs", Mcp.TTL_MS);
        r.put("cacheScope", "public");
        return JsonRpc.complete(r);
    }

    private Response listTools(String agentId, Upstream upstream, McpRequest req, String requestId) {
        ToolCatalog.Snapshot snapshot;
        try {
            snapshot = catalog.refresh(upstream);
        } catch (UpstreamException e) {
            log.warn("tools/list from {} failed: {}", upstream.name(), e.getMessage());
            tryAudit(AuditRecord.of(Kind.DECISION).request(requestId, requestId).agent(agentId)
                    .target(upstream.name(), "tools/list", null)
                    .decision(Decision.deny(StageId.PINNING, null, "STAGE_ERROR")).build());
            return new Response(200, JsonRpc.error(req.id(), Mcp.INTERNAL_ERROR, "Upstream tool list unavailable", null));
        }
        ArrayNode visible = Json.STRICT.createArrayNode();
        List<Decision> hidden = new ArrayList<>();
        List<String> hiddenNames = new ArrayList<>();
        for (ToolCatalog.Entry entry : snapshot.tools().values()) {
            String name = entry.tool().get("name").stringValue();
            Decision pin = switch (pins.check(upstream.name(), entry.tool(), entry.fingerprint())) {
                case OK -> null;
                case MISSING -> Decision.deny(StageId.PINNING, null, "PIN_MISSING");
                case MISMATCH -> Decision.deny(StageId.PINNING, null, "PIN_MISMATCH");
                case SUSPICIOUS -> Decision.deny(StageId.PINNING, null, "TOOL_DESCRIPTION_SUSPICIOUS");
            };
            boolean permitted = policy.mayList(agentId, upstream.name(), name);
            if (pin == null && permitted) {
                visible.add(entry.tool());
                continue;
            }
            if (pin != null) {
                hidden.add(pin);
                hiddenNames.add(name);
            }
            if (!permitted) {
                Decision d = policy.evaluate(agentId, upstream.name(), name, null);
                hidden.add(d.allowed() ? Decision.deny(StageId.POLICY, d.ruleId(), "NO_MATCHING_RULE") : d);
                hiddenNames.add(name);
            }
        }
        ObjectNode detail = Json.object();
        detail.put("offered", snapshot.tools().size());
        detail.put("listed", visible.size());
        ArrayNode hiddenArr = detail.putArray("hiddenTools");
        hiddenNames.stream().distinct().forEach(hiddenArr::add);
        try {
            audit.append(AuditRecord.of(Kind.DECISION).request(requestId, requestId).agent(agentId)
                    .target(upstream.name(), "tools/list", null)
                    .decision(Decision.allow(StageId.PIPELINE)).reasons(hidden).detail(detail).build());
        } catch (RuntimeException e) {
            log.error("Audit unavailable, refusing tools/list: {}", e.toString());
            return new Response(200, JsonRpc.error(req.id(), Mcp.INTERNAL_ERROR, "Blocked by KI Self-Secure (reason: AUDIT_UNAVAILABLE)", null));
        }
        ObjectNode result = Json.object();
        result.set("tools", visible);
        result.put("ttlMs", Mcp.TTL_MS);
        // The list is filtered per agent, so it must not be shared across tokens.
        result.put("cacheScope", "private");
        return new Response(200, JsonRpc.success(req.id(), JsonRpc.complete(result)));
    }

    private Response callTool(String agentId, Upstream upstream, McpRequest req, String requestId) {
        String tool = req.toolName();
        JsonNode args = req.arguments() != null ? req.arguments() : Json.object();
        CallContext ctx = new CallContext(agentId, upstream.name(), "tools/call", tool, args, Instant.now(), requestId, requestId);

        InspectionPipeline.Outcome outcome = pipeline.onRequest(ctx);
        Decision decision = outcome.decision();
        try {
            audit.append(AuditRecord.of(Kind.DECISION).request(requestId, requestId).agent(agentId)
                    .target(upstream.name(), "tools/call", tool).decision(decision).reasons(outcome.all())
                    .arguments(args).build());
        } catch (RuntimeException e) {
            // Fail-closed: without a DECISION entry nothing reaches the upstream (ADR-004).
            log.error("Audit unavailable, denying call {}: {}", requestId, e.toString());
            return toolError(req, JsonRpc.blockedMessage(null, "AUDIT_UNAVAILABLE"));
        }
        if (decision.verdict() != Verdict.ALLOW) {
            // REQUIRE_APPROVAL behaves like DENY until approvals exist (architektur.md §4.1 step 5).
            return toolError(req, JsonRpc.blockedMessage(decision.ruleId(), decision.reason()));
        }
        // Mark before forwarding: from here on the agent may see what the source returns (ADR-008).
        untrusted.recordForwarded(ctx);

        ObjectNode params = Json.object();
        params.put("name", tool);
        params.set("arguments", args);
        ObjectNode result;
        try {
            result = client.request(upstream, "tools/call", params);
        } catch (UpstreamStreamRejectedException e) {
            auditResult(ctx, "DENY", StageId.UPSTREAM, "UPSTREAM_STREAM_REJECTED", e.getMessage());
            return toolError(req, JsonRpc.blockedMessage(null, "UPSTREAM_STREAM_REJECTED"));
        } catch (UpstreamErrorException e) {
            auditResult(ctx, "ALLOW", StageId.UPSTREAM, null, "upstream error " + e.code());
            return new Response(200, JsonRpc.error(req.id(), e.code(), e.getMessage(), null));
        } catch (UpstreamException e) {
            log.warn("tools/call {} on {} failed: {}", tool, upstream.name(), e.getMessage());
            auditResult(ctx, "ALLOW", StageId.UPSTREAM, null, "upstream unavailable");
            return toolError(req, "Upstream " + upstream.name() + " is not available.");
        }

        // Only the firewall may write into its own _meta namespace (redaction notes, audit detail).
        ResponseInspectionStage.stripOwnMeta(result);
        InspectionPipeline.Outcome response = pipeline.onResponse(ctx, result);
        Decision rd = response.decision();
        ObjectNode delivered = result;
        if (rd.verdict() == Verdict.DENY) {
            auditResult(ctx, rd, response.all(), result, null);
            return toolError(req, JsonRpc.blockedMessage(rd.ruleId(), rd.reason()));
        }
        ObjectNode redactionDetail = null;
        if (rd.verdict() == Verdict.REDACT && rd.redactedResult() instanceof ObjectNode redacted) {
            delivered = redacted;
            redactionDetail = ResponseInspectionStage.takeAuditDetail(redacted);
        }
        auditResult(ctx, rd, response.all(), result, redactionDetail);
        return new Response(200, JsonRpc.success(req.id(), JsonRpc.complete(delivered.deepCopy())));
    }

    private Response toolError(McpRequest req, String text) {
        return new Response(200, JsonRpc.success(req.id(), JsonRpc.toolError(text)));
    }

    /** @param redactions reasons, counts and injection pattern ids of S3, never the redacted text */
    private void auditResult(CallContext ctx, Decision d, List<Decision> all, ObjectNode upstreamResult, ObjectNode redactions) {
        ObjectNode detail = Json.object();
        detail.put("upstreamIsError", upstreamResult.path("isError").asBoolean(false));
        detail.put("redacted", d.verdict() == Verdict.REDACT);
        if (redactions != null) {
            detail.setAll(redactions);
        }
        tryAudit(AuditRecord.of(Kind.RESULT).request(ctx.requestId(), ctx.traceId()).agent(ctx.agentId())
                .target(ctx.upstream(), ctx.method(), ctx.toolName()).decision(d).reasons(all).detail(detail).build());
    }

    private void auditResult(CallContext ctx, String verdict, StageId stage, String reason, String note) {
        ObjectNode detail = Json.object();
        detail.put("note", note);
        tryAudit(AuditRecord.of(Kind.RESULT).request(ctx.requestId(), ctx.traceId()).agent(ctx.agentId())
                .target(ctx.upstream(), ctx.method(), ctx.toolName()).verdict(verdict, stage.name(), null, reason)
                .detail(detail).build());
    }

    private void auditProtocol(String agentId, String upstream, McpRequest req, String requestId, McpException e) {
        String reason = e.code() == Mcp.METHOD_NOT_FOUND ? "METHOD_NOT_ALLOWED" : null;
        ObjectNode detail = Json.object();
        detail.put("code", e.code());
        detail.put("httpStatus", e.httpStatus());
        tryAudit(AuditRecord.of(Kind.PROTOCOL).request(requestId, requestId).agent(agentId)
                .target(upstream, req != null ? req.method() : null, req != null ? req.toolName() : null)
                .verdict(Verdict.DENY.name(), StageId.PROTOCOL.name(), null, reason).detail(detail).build());
    }

    /** RESULT and PROTOCOL entries: a failure is logged but changes nothing (Bedrohungsmodell §5.4). */
    private void tryAudit(AuditRecord r) {
        try {
            audit.append(r);
        } catch (RuntimeException e) {
            log.error("Audit entry {} for {} could not be written: {}", r.kind(), r.requestId(), e.toString());
        }
    }
}
