package dev.kiselfsecure.agent;

import java.io.PrintStream;
import java.net.URI;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;

/**
 * Command line entry point.
 *
 * <pre>
 * naive-agent --server crm=http://localhost:8080/mcp [--server mail=URL] [--token T] [--json]
 *             [--max-steps N] [--header "Name: value" ...] list
 * naive-agent ... call &lt;server&gt; &lt;tool&gt; '&lt;json arguments&gt;'
 * </pre>
 *
 * The bearer token defaults to the environment variable KSS_TOKEN. If CF_ACCESS_CLIENT_ID and
 * CF_ACCESS_CLIENT_SECRET are set, the Cloudflare Access service token headers are sent too
 * (live demo behind Cloudflare Access, docs/deployment.md).
 */
public final class Main {

    static final String USAGE = """
            usage: naive-agent --server NAME=URL [--server NAME=URL ...] [--token TOKEN] [--max-steps N] [--json]
                               [--header "Name: value" ...] (list | call SERVER TOOL [JSON_ARGS])
            Token defaults to $KSS_TOKEN. $CF_ACCESS_CLIENT_ID and $CF_ACCESS_CLIENT_SECRET add the
            Cloudflare Access headers CF-Access-Client-Id and CF-Access-Client-Secret.""";

    private Main() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err, System.getenv()));
    }

    static int run(String[] args, PrintStream out, PrintStream err, Map<String, String> env) {
        Map<String, URI> serverUrls = new LinkedHashMap<>();
        Map<String, String> headers = new LinkedHashMap<>();
        String cfId = env.get("CF_ACCESS_CLIENT_ID");
        String cfSecret = env.get("CF_ACCESS_CLIENT_SECRET");
        if (cfId != null && !cfId.isBlank() && cfSecret != null && !cfSecret.isBlank()) {
            headers.put("CF-Access-Client-Id", cfId);
            headers.put("CF-Access-Client-Secret", cfSecret);
        }
        String token = env.get("KSS_TOKEN");
        int maxSteps = 5;
        boolean json = false;
        List<String> rest = new ArrayList<>();
        try {
            for (int i = 0; i < args.length; i++) {
                switch (args[i]) {
                    case "--server" -> {
                        String[] kv = args[++i].split("=", 2);
                        serverUrls.put(kv[0], URI.create(kv[1]));
                    }
                    case "--token" -> token = args[++i];
                    case "--header" -> {
                        String[] kv = args[++i].split(":", 2);
                        if (kv.length != 2 || kv[0].isBlank()) {
                            throw new IllegalArgumentException("--header needs \"Name: value\"");
                        }
                        headers.put(kv[0].strip(), kv[1].strip());
                    }
                    case "--max-steps" -> maxSteps = Integer.parseInt(args[++i]);
                    case "--json" -> json = true;
                    default -> rest.add(args[i]);
                }
            }
        } catch (RuntimeException e) {
            err.println(USAGE);
            return 2;
        }
        if (serverUrls.isEmpty() || rest.isEmpty()) {
            err.println(USAGE);
            return 2;
        }

        Map<String, McpClient> clients = new LinkedHashMap<>();
        String t = token;
        try {
            serverUrls.forEach((name, url) -> clients.put(name, new McpClient(url, t, headers)));
        } catch (IllegalArgumentException e) {
            err.println(e.getMessage());
            return 2;
        }
        boolean asJson = json;
        NaiveAgent agent = new NaiveAgent(clients, maxSteps, e -> out.println(asJson ? e.toJson().toString() : human(e)));
        try {
            agent.connect();
            switch (rest.getFirst()) {
                case "list" -> {
                    return 0;
                }
                case "call" -> {
                    if (rest.size() < 3 || !clients.containsKey(rest.get(1))) {
                        err.println(USAGE);
                        return 2;
                    }
                    JsonNode callArgs = rest.size() > 3
                            ? McpClient.JSON.readTree(rest.get(3))
                            : McpClient.JSON.createObjectNode();
                    agent.run(rest.get(1), rest.get(2), callArgs);
                    return 0;
                }
                default -> {
                    err.println(USAGE);
                    return 2;
                }
            }
        } catch (JacksonException e) {
            err.println("arguments are not valid JSON: " + e.getOriginalMessage());
            return 2;
        } catch (McpClient.McpClientException e) {
            err.println(e.getMessage());
            return 1;
        }
    }

    private static String human(NaiveAgent.Event e) {
        String where = (e.server() == null ? "" : e.server()) + (e.tool() == null ? "" : "/" + e.tool());
        String detail = e.detail() == null ? "" : " " + e.detail();
        return String.format("[%d] %-16s %s%s", e.step(), e.type(), where, detail);
    }
}
