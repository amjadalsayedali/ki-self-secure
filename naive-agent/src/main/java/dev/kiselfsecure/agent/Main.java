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
 *             [--max-steps N] list
 * naive-agent ... call &lt;server&gt; &lt;tool&gt; '&lt;json arguments&gt;'
 * </pre>
 *
 * The bearer token defaults to the environment variable KSS_TOKEN.
 */
public final class Main {

    static final String USAGE = """
            usage: naive-agent --server NAME=URL [--server NAME=URL ...] [--token TOKEN] [--max-steps N] [--json]
                               (list | call SERVER TOOL [JSON_ARGS])
            Token defaults to $KSS_TOKEN.""";

    private Main() {}

    public static void main(String[] args) {
        System.exit(run(args, System.out, System.err, System.getenv("KSS_TOKEN")));
    }

    static int run(String[] args, PrintStream out, PrintStream err, String envToken) {
        Map<String, URI> serverUrls = new LinkedHashMap<>();
        String token = envToken;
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
        serverUrls.forEach((name, url) -> clients.put(name, new McpClient(url, t)));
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
