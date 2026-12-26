package dev.kiselfsecure.gateway.live;

import dev.kiselfsecure.gateway.support.Json;
import jakarta.servlet.http.HttpServlet;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import tools.jackson.databind.JsonNode;

/**
 * Serves the page, its files, {@code GET /live/api/feed?after=<seq>} and {@code POST /live/api/selftest}.
 *
 * <p>There is no login, so the browser must not become a way in: the Host header has to be a local name
 * (stops DNS rebinding), the self-test needs a custom header that other origins cannot send without a CORS
 * preflight (never granted), and the strict CSP allows only the page's own files.
 */
final class LiveServlet extends HttpServlet {

    private static final Logger log = LoggerFactory.getLogger(LiveServlet.class);

    static final String CSP = "default-src 'none'; script-src 'self'; style-src 'self'; font-src 'self'; "
            + "img-src 'self'; connect-src 'self'; manifest-src 'self'; base-uri 'none'; form-action 'none'; "
            + "frame-ancestors 'none'";
    static final String SELF_TEST_HEADER = "X-KSS-Live";
    private static final long SELF_TEST_PAUSE_MS = 3_000;

    /** Path to content type. Only these files exist; nothing is resolved from the request path. */
    private static final Map<String, String> FILES = Map.of(
            "/index.html", "text/html; charset=utf-8",
            "/live.css", "text/css; charset=utf-8",
            "/live.js", "text/javascript; charset=utf-8",
            "/scene.js", "text/javascript; charset=utf-8",
            "/gabarito.woff2", "font/woff2",
            "/app.webmanifest", "application/manifest+json",
            "/icon-192.png", "image/png",
            "/icon-512.png", "image/png");

    private final transient LiveFeed feed;
    private final transient SelfTest selfTest;
    private final Set<String> allowedHosts;
    private long lastSelfTest;

    LiveServlet(LiveFeed feed, SelfTest selfTest, Set<String> allowedHosts) {
        this.feed = feed;
        this.selfTest = selfTest;
        this.allowedHosts = Set.copyOf(allowedHosts);
    }

    @Override
    protected void service(HttpServletRequest req, HttpServletResponse res) throws IOException {
        res.setHeader("Content-Security-Policy", CSP);
        res.setHeader("X-Content-Type-Options", "nosniff");
        res.setHeader("Referrer-Policy", "no-referrer");
        res.setHeader("Cross-Origin-Resource-Policy", "same-origin");
        res.setHeader("Cache-Control", "no-store");
        if (!allowedHosts.contains(hostName(req.getHeader("Host")))) {
            res.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        String path = req.getPathInfo();
        if (path == null) {
            res.setStatus(HttpServletResponse.SC_FOUND);
            res.setHeader("Location", "/live/");
            return;
        }
        boolean isSelfTest = path.equals("/api/selftest");
        if (!req.getMethod().equals(isSelfTest ? "POST" : "GET")) {
            res.setHeader("Allow", isSelfTest ? "POST" : "GET");
            res.setStatus(HttpServletResponse.SC_METHOD_NOT_ALLOWED);
            return;
        }
        try {
            if (isSelfTest) {
                selfTest(req, res);
            } else if (path.equals("/api/feed")) {
                feed(req, res);
            } else {
                file(path.equals("/") ? "/index.html" : path, res);
            }
        } catch (RuntimeException e) {
            // Database or audit log unavailable. The page then says so instead of showing old data as live.
            log.warn("live view: {} failed: {}", path, e.toString());
            res.setStatus(HttpServletResponse.SC_SERVICE_UNAVAILABLE);
        }
    }

    private void feed(HttpServletRequest req, HttpServletResponse res) throws IOException {
        String after = req.getParameter("after");
        if (after != null && !after.matches("[0-9]{1,18}")) {
            res.setStatus(HttpServletResponse.SC_BAD_REQUEST);
            return;
        }
        json(res, feed.read(after == null ? 0 : Long.parseLong(after)));
    }

    private void selfTest(HttpServletRequest req, HttpServletResponse res) throws IOException {
        if (!"1".equals(req.getHeader(SELF_TEST_HEADER))) {
            res.setStatus(HttpServletResponse.SC_FORBIDDEN);
            return;
        }
        // The audit log is append-only, so do not let a stuck button fill it.
        synchronized (this) {
            long now = System.nanoTime() / 1_000_000;
            if (lastSelfTest != 0 && now - lastSelfTest < SELF_TEST_PAUSE_MS) {
                res.setStatus(429);
                return;
            }
            lastSelfTest = now;
        }
        json(res, selfTest.run());
    }

    private void file(String path, HttpServletResponse res) throws IOException {
        String type = FILES.get(path);
        if (type == null) {
            res.setStatus(HttpServletResponse.SC_NOT_FOUND);
            return;
        }
        try (InputStream in = LiveServlet.class.getResourceAsStream("/live" + path)) {
            if (in == null) {
                res.setStatus(HttpServletResponse.SC_NOT_FOUND);
                return;
            }
            res.setContentType(type);
            in.transferTo(res.getOutputStream());
        }
    }

    private static void json(HttpServletResponse res, JsonNode body) throws IOException {
        res.setContentType("application/json");
        res.getOutputStream().write(Json.STRICT.writeValueAsString(body).getBytes(StandardCharsets.UTF_8));
    }

    /** Host header without the port, lower case; "" if missing. */
    static String hostName(String host) {
        return host == null ? "" : host.replaceFirst(":[0-9]*$", "").toLowerCase(Locale.ROOT);
    }
}
