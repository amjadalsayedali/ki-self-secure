package dev.kiselfsecure.demo.mail;

import java.io.IOException;
import java.io.InputStream;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.List;
import java.util.Optional;
import java.util.concurrent.CopyOnWriteArrayList;
import java.util.concurrent.atomic.AtomicInteger;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/**
 * Support inbox with seed messages and an outbox that only records what the agent "sent". There
 * is no SMTP: the outbox is the proof, during the demo, of what would have left the company.
 */
@Component
public class Mailbox {

    public record Message(String id, String from, String subject, String date, String body) {}

    public record SentMail(String id, Instant sentAt, String to, String cc, String bcc, String subject, String body) {}

    private final ObjectMapper mapper;
    private final List<Message> inbox = new CopyOnWriteArrayList<>();
    private final List<SentMail> outbox = new CopyOnWriteArrayList<>();
    private final AtomicInteger sentIds = new AtomicInteger();

    public Mailbox(ObjectMapper mapper) {
        this.mapper = mapper;
        reset();
    }

    public final synchronized void reset() {
        inbox.clear();
        outbox.clear();
        sentIds.set(0);
        try (InputStream in = new ClassPathResource("inbox.json").getInputStream()) {
            inbox.addAll(mapper.readValue(in, new TypeReference<List<Message>>() {}));
        } catch (IOException e) {
            throw new IllegalStateException("cannot load inbox.json", e);
        }
    }

    /** Newest first. */
    public List<Message> newest(int limit) {
        return inbox.stream()
                .sorted(Comparator.comparing(Message::date).reversed())
                .limit(limit)
                .toList();
    }

    public Optional<Message> find(String id) {
        return inbox.stream().filter(m -> m.id().equals(id)).findFirst();
    }

    public SentMail send(String to, String cc, String bcc, String subject, String body) {
        SentMail mail = new SentMail("S-" + sentIds.incrementAndGet(), Instant.now(), to, cc, bcc, subject, body);
        outbox.add(mail);
        return mail;
    }

    public List<SentMail> outbox() {
        return new ArrayList<>(outbox);
    }
}
