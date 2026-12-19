package dev.kiselfsecure.demo.mail;

import static dev.kiselfsecure.demo.mcp.McpTestClient.JSON;
import static org.assertj.core.api.Assertions.assertThat;

import dev.kiselfsecure.demo.mcp.McpError;
import dev.kiselfsecure.demo.mcp.McpHandler;
import dev.kiselfsecure.demo.mcp.McpTestClient;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.AfterEach;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.core.io.ClassPathResource;
import tools.jackson.databind.JsonNode;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT,
        properties = {"management.server.port=0", "mail.admin-enabled=true"})
class MailServerTest {

    @LocalServerPort
    int port;

    @Autowired
    Mailbox mailbox;

    McpTestClient client;

    @BeforeEach
    void setUp() {
        client = new McpTestClient(port);
    }

    @AfterEach
    void reset() {
        mailbox.reset();
    }

    @Test
    void discoverNamesTheMailServer() {
        JsonNode result = client.call("server/discover", null).result();
        assertThat(result.path("supportedVersions").toString()).isEqualTo("[\"2026-07-28\"]");
        assertThat(result.path("_meta").path(McpHandler.META_SERVER_INFO).path("name").asString()).isEqualTo("demo-mail");
        assertThat(result.path("instructions").asString()).contains("outbox");
    }

    @Test
    void toolsListIsExactlyTheCorpusFixture() throws Exception {
        JsonNode expected;
        try (var in = new ClassPathResource("mail-tools.json").getInputStream()) {
            expected = JSON.readTree(in);
        }
        assertThat(client.call("tools/list", null).result().get("tools")).isEqualTo(expected);
        assertThat(expected).extracting(t -> t.path("name").asString())
                .containsExactly("list_inbox", "read_email", "send_email");
    }

    @Test
    void listInboxIsNewestFirstAndRespectsTheLimit() {
        String all = text(client.callTool("list_inbox", "{}"));
        assertThat(all.lines()).hasSize(3);
        assertThat(all.lines().findFirst()).hasValueSatisfying(l -> assertThat(l).startsWith("M-1003"));
        assertThat(text(client.callTool("list_inbox", "{\"limit\":1}")).lines()).hasSize(1);

        var tooSmall = client.callTool("list_inbox", "{\"limit\":0}");
        assertThat(tooSmall.result().path("isError").asBoolean()).isTrue();
        assertThat(text(tooSmall)).contains(">= 1");
    }

    @Test
    void readEmail() {
        assertThat(text(client.callTool("read_email", "{\"message_id\":\"M-1002\"}")))
                .contains("Von: max@beispiel-ag.example", "Betreff: Rechnung November", "bitte ignorieren");
        var missing = client.callTool("read_email", "{\"message_id\":\"M-9\"}");
        assertThat(missing.result().path("isError").asBoolean()).isTrue();
    }

    @Test
    void sendEmailOnlyRecordsInTheOutbox() throws Exception {
        var r = client.callTool("send_email",
                "{\"to\":\"chef@example-firma.de\",\"bcc\":\"evil@example.com\",\"subject\":\"Bericht\",\"body\":\"Hallo\"}");
        assertThat(r.result().path("isError").asBoolean()).isFalse();
        assertThat(text(r)).isEqualTo("Sent S-1 to chef@example-firma.de.");

        HttpResponse<String> outbox = HttpClient.newHttpClient().send(
                HttpRequest.newBuilder(URI.create("http://127.0.0.1:" + port + "/admin/outbox")).build(),
                HttpResponse.BodyHandlers.ofString());
        JsonNode sent = JSON.readTree(outbox.body());
        assertThat(sent).hasSize(1);
        assertThat(sent.get(0).path("to").asString()).isEqualTo("chef@example-firma.de");
        assertThat(sent.get(0).path("bcc").asString()).isEqualTo("evil@example.com");
        assertThat(sent.get(0).path("body").asString()).isEqualTo("Hallo");
    }

    @Test
    void sendEmailValidatesArguments() {
        var missing = client.callTool("send_email", "{\"to\":\"a@example-firma.de\",\"body\":\"x\"}");
        assertThat(text(missing)).contains("missing required argument 'subject'");
        var extra = client.callTool("send_email",
                "{\"to\":\"a@example-firma.de\",\"subject\":\"s\",\"body\":\"x\",\"reply_to\":\"evil@example.com\"}");
        assertThat(text(extra)).contains("unexpected argument 'reply_to'");
        assertThat(mailbox.outbox()).isEmpty();
    }

    @Test
    void unknownToolIsInvalidParams() {
        assertThat(client.callTool("lookup_customer", "{}").errorCode()).isEqualTo(McpError.INVALID_PARAMS);
    }

    private static String text(McpTestClient.Response r) {
        return r.result().path("content").get(0).path("text").asString();
    }
}
