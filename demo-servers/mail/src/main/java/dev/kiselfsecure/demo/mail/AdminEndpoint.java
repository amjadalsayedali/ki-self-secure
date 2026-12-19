package dev.kiselfsecure.demo.mail;

import java.util.List;
import java.util.Map;
import org.springframework.boot.autoconfigure.condition.ConditionalOnBooleanProperty;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Demo controls: show what the agent "sent" and restore the seed inbox. Only active with
 * MAIL_ADMIN_ENABLED=true; reachable inside the Docker network only, never through the tunnel.
 */
@RestController
@ConditionalOnBooleanProperty("mail.admin-enabled")
public class AdminEndpoint {

    private final Mailbox mailbox;

    public AdminEndpoint(Mailbox mailbox) {
        this.mailbox = mailbox;
    }

    @GetMapping("/admin/outbox")
    public List<Mailbox.SentMail> outbox() {
        return mailbox.outbox();
    }

    @PostMapping("/admin/reset")
    public Map<String, Boolean> reset() {
        mailbox.reset();
        return Map.of("reset", true);
    }
}
