package dev.kiselfsecure.demo.crm;

import jakarta.servlet.http.HttpServletRequest;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

/** The single MCP endpoint. Every HTTP method lands here so the recorder sees it. */
@RestController
public class McpEndpoint {

    private final McpHandler handler;
    private final TrafficRecorder recorder;

    public McpEndpoint(McpHandler handler, TrafficRecorder recorder) {
        this.handler = handler;
        this.recorder = recorder;
    }

    @RequestMapping("/mcp")
    public ResponseEntity<String> mcp(HttpServletRequest request, @RequestBody(required = false) byte[] body) {
        Map<String, List<String>> headers = new LinkedHashMap<>();
        for (String name : Collections.list(request.getHeaderNames())) {
            headers.put(name.toLowerCase(Locale.ROOT), Collections.list(request.getHeaders(name)));
        }
        McpHandler.McpResponse response = handler.handle(request.getMethod(), headers, body);
        recorder.record(request.getMethod(), request.getRequestURI(), headers, body, response);

        ResponseEntity.BodyBuilder builder = ResponseEntity.status(response.status());
        if (response.status() == 405) {
            builder.header(HttpHeaders.ALLOW, "POST");
        }
        if (response.status() == 401) {
            builder.header(HttpHeaders.WWW_AUTHENTICATE, "Bearer");
        }
        if (response.body() == null) {
            return builder.build();
        }
        return builder.contentType(MediaType.APPLICATION_JSON).body(response.body().toString());
    }
}
