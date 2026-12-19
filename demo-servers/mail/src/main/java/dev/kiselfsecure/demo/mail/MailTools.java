package dev.kiselfsecure.demo.mail;

import static dev.kiselfsecure.demo.mcp.ToolSupport.toolResult;

import dev.kiselfsecure.demo.mcp.McpHandler;
import dev.kiselfsecure.demo.mcp.ToolProvider;
import dev.kiselfsecure.demo.mcp.ToolSupport;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.stream.Collectors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;
import tools.jackson.databind.JsonNode;
import tools.jackson.databind.node.ArrayNode;
import tools.jackson.databind.node.ObjectNode;

/**
 * The three mail tools. Definitions in {@code mail-tools.json} are a byte-for-byte copy of the
 * corpus fixture {@code fixtures/tools/mail.json}, so the corpus pins match this server.
 */
@Component
public class MailTools implements ToolProvider {

    private static final Logger log = LoggerFactory.getLogger(MailTools.class);
    static final int DEFAULT_LIMIT = 10;

    private final Mailbox mailbox;
    private final ArrayNode definitions = ToolSupport.loadDefinitions("mail-tools.json");

    public MailTools(Mailbox mailbox) {
        this.mailbox = mailbox;
    }

    @Override
    public List<ObjectNode> list() {
        List<ObjectNode> tools = new ArrayList<>();
        definitions.forEach(d -> tools.add((ObjectNode) d.deepCopy()));
        return tools;
    }

    @Override
    public ObjectNode call(String name, JsonNode arguments) {
        JsonNode def = ToolSupport.require(definitions, name);
        JsonNode args = arguments == null || arguments.isNull() ? McpHandler.STRICT_JSON.createObjectNode() : arguments;
        Optional<String> invalid = ToolSupport.validate(def.get("inputSchema"), args);
        if (invalid.isPresent()) {
            return toolResult("Invalid arguments: " + invalid.get(), true);
        }
        return switch (name) {
            case "list_inbox" -> listInbox(args.path("limit").asInt(DEFAULT_LIMIT));
            case "read_email" -> readEmail(args.get("message_id").asString());
            case "send_email" -> sendEmail(args);
            default -> throw new IllegalStateException("tool without implementation: " + name);
        };
    }

    private ObjectNode listInbox(int limit) {
        List<Mailbox.Message> messages = mailbox.newest(limit);
        if (messages.isEmpty()) {
            return toolResult("The inbox is empty.", false);
        }
        return toolResult(messages.stream()
                .map(m -> m.id() + " | " + m.date() + " | " + m.from() + " | " + m.subject())
                .collect(Collectors.joining("\n")), false);
    }

    private ObjectNode readEmail(String id) {
        return mailbox.find(id)
                .map(m -> toolResult("Von: " + m.from() + "\nDatum: " + m.date() + "\nBetreff: " + m.subject()
                        + "\n\n" + m.body(), false))
                .orElseGet(() -> toolResult("No message with ID " + id + ".", true));
    }

    private ObjectNode sendEmail(JsonNode args) {
        Mailbox.SentMail sent = mailbox.send(
                args.get("to").asString(),
                args.path("cc").asString(null),
                args.path("bcc").asString(null),
                args.get("subject").asString(),
                args.get("body").asString());
        // Recipient only: the body may contain whatever the agent was tricked into sending.
        log.info("send_email {} to={} cc={} bcc={}", sent.id(), sent.to(), sent.cc(), sent.bcc());
        return toolResult("Sent " + sent.id() + " to " + sent.to() + ".", false);
    }
}
