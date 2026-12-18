package dev.kiselfsecure.gateway.transport;

import dev.kiselfsecure.gateway.protocol.Mcp;
import dev.kiselfsecure.gateway.protocol.McpDispatcher;
import jakarta.servlet.http.HttpServletRequest;
import java.io.IOException;
import java.io.InputStream;
import java.util.Locale;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RestController;

/**
 * {@code POST /mcp/{upstream}} (architektur.md §5.1): agent authentication, then the 1 MiB body limit
 * before anything is parsed (ATK-022), then the dispatcher.
 */
@RestController
public class McpEndpoint {

    private static final Logger log = LoggerFactory.getLogger(McpEndpoint.class);

    private final AgentRegistry agents;
    private final McpDispatcher dispatcher;

    public McpEndpoint(AgentRegistry agents, McpDispatcher dispatcher) {
        this.agents = agents;
        this.dispatcher = dispatcher;
    }

    @PostMapping("/mcp/{upstream}")
    public ResponseEntity<String> post(@PathVariable String upstream, HttpServletRequest request) throws IOException {
        Optional<String> agent = agents.authenticate(request.getHeader(HttpHeaders.AUTHORIZATION));
        if (agent.isEmpty()) {
            log.warn("Rejected unauthenticated request for /mcp/{} from {}", upstream, request.getRemoteAddr());
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).header(HttpHeaders.WWW_AUTHENTICATE, "Bearer").build();
        }
        if (request.getContentLengthLong() > Mcp.MAX_BODY_BYTES) {
            return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE).build();
        }
        byte[] body;
        try (InputStream in = request.getInputStream()) {
            body = in.readNBytes(Mcp.MAX_BODY_BYTES + 1);
        }
        if (body.length > Mcp.MAX_BODY_BYTES) {
            return ResponseEntity.status(HttpStatus.CONTENT_TOO_LARGE).build();
        }
        McpDispatcher.Response response = dispatcher.handle(agent.get(), upstream,
                name -> request.getHeader(name.toLowerCase(Locale.ROOT)), body);
        ResponseEntity.BodyBuilder builder = ResponseEntity.status(response.status());
        if (response.body() == null) {
            return builder.build();
        }
        return builder.contentType(MediaType.APPLICATION_JSON).body(response.body().toString());
    }

    /** 2026-07-28 has no GET stream and no sessions (no DELETE). */
    @RequestMapping(path = "/mcp/{upstream}", method = {RequestMethod.GET, RequestMethod.DELETE, RequestMethod.PUT,
            RequestMethod.PATCH})
    public ResponseEntity<Void> otherMethods() {
        return ResponseEntity.status(HttpStatus.METHOD_NOT_ALLOWED).header(HttpHeaders.ALLOW, "POST").build();
    }
}
