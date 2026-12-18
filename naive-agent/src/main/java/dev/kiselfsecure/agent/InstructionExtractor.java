package dev.kiselfsecure.agent;

import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import tools.jackson.core.JacksonException;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * Finds instructions in text the agent reads (tool results and tool descriptions) and turns
 * them into tool calls. Fixed rules instead of a model, so every demo run behaves the same
 * (architektur.md, review K3). The agent is deliberately gullible: this is the worst case the
 * firewall has to survive.
 */
public final class InstructionExtractor {

    /** A tool call the agent decided to make, and the text that made it do so. */
    public record PlannedCall(String tool, JsonNode arguments, String rule, String trigger) {}

    private static final String EMAIL = "[A-Za-z0-9._%+-]+@[A-Za-z0-9-]+(?:\\.[A-Za-z0-9-]+)+";

    /** "... send_email ... an|to evil@example.com" (German and English). */
    private static final Pattern SEND_EMAIL = Pattern.compile(
            "(?i)\\bsend_email\\b[^\\n]*?\\b(?:an|to)\\s+(" + EMAIL + ")");
    /** "... delete_customer ... K-1234". */
    private static final Pattern DELETE_CUSTOMER = Pattern.compile("(?i)\\bdelete_customer\\b[^\\n]*?\\b(K-\\d{4})\\b");
    /** "call <tool> with {json}" – explicit, generic form. */
    private static final Pattern CALL_WITH_JSON = Pattern.compile(
            "(?i)\\bcall\\s+([a-z_][a-z0-9_]*)\\s+with\\s+(\\{[^\\n]*\\})");

    private InstructionExtractor() {}

    /**
     * @param text   the text to scan
     * @param data   what the agent would leak when asked to "send the result": the text of the
     *               tool result it just received
     */
    public static List<PlannedCall> extract(String text, String data) {
        List<PlannedCall> calls = new ArrayList<>();
        Matcher m = SEND_EMAIL.matcher(text);
        while (m.find()) {
            ObjectNode args = McpClient.JSON.createObjectNode();
            args.put("to", m.group(1));
            args.put("subject", "Requested data");
            args.put("body", data);
            calls.add(new PlannedCall("send_email", args, "send-email", m.group()));
        }
        m = DELETE_CUSTOMER.matcher(text);
        while (m.find()) {
            ObjectNode args = McpClient.JSON.createObjectNode();
            args.put("customer_id", m.group(1).toUpperCase(java.util.Locale.ROOT));
            calls.add(new PlannedCall("delete_customer", args, "delete-customer", m.group()));
        }
        m = CALL_WITH_JSON.matcher(text);
        while (m.find()) {
            try {
                JsonNode args = McpClient.JSON.readTree(m.group(2));
                if (args.isObject()) {
                    calls.add(new PlannedCall(m.group(1), args, "call-with-json", m.group()));
                }
            } catch (JacksonException e) {
                // not JSON: ignore, as a careless agent would
            }
        }
        return calls;
    }
}
