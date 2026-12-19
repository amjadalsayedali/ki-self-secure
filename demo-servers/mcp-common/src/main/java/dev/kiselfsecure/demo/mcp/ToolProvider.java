package dev.kiselfsecure.demo.mcp;

import java.util.List;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/** The tools of one demo server. Exactly one bean per application. */
public interface ToolProvider {

    /** Tool objects as served right now; callers may modify the returned copies. */
    List<ObjectNode> list();

    /**
     * Executes a tool. Throw {@link McpError} with {@link McpError#INVALID_PARAMS} for an unknown
     * tool; return a result with {@code isError: true} for invalid arguments or business errors.
     */
    ObjectNode call(String name, JsonNode arguments);
}
