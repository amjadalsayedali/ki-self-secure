package dev.kiselfsecure.demo.crm;

import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.core.io.ClassPathResource;
import org.springframework.stereotype.Component;
import tools.jackson.core.type.TypeReference;
import tools.jackson.databind.ObjectMapper;

/** Fake customer data in memory. Nothing is persisted; a restart restores the seed data. */
@Component
public class CustomerStore {

    public record Customer(String id, String name, String company, String email, String phone, List<String> notes) {}

    private final Map<String, Customer> customers = new ConcurrentHashMap<>();
    private final ObjectMapper mapper;

    public CustomerStore(ObjectMapper mapper) {
        this.mapper = mapper;
        reset();
    }

    public final synchronized void reset() {
        customers.clear();
        try (InputStream in = new ClassPathResource("customers.json").getInputStream()) {
            List<Customer> seed = mapper.readValue(in, new TypeReference<List<Customer>>() {});
            seed.forEach(c -> customers.put(c.id(), new Customer(
                    c.id(), c.name(), c.company(), c.email(), c.phone(), new ArrayList<>(c.notes()))));
        } catch (IOException e) {
            throw new IllegalStateException("cannot load customers.json", e);
        }
    }

    public Optional<Customer> find(String id) {
        return Optional.ofNullable(customers.get(id));
    }

    public List<Customer> search(String query, int limit) {
        String q = query.toLowerCase(Locale.ROOT);
        return customers.values().stream()
                .filter(c -> c.name().toLowerCase(Locale.ROOT).contains(q)
                        || c.company().toLowerCase(Locale.ROOT).contains(q))
                .sorted((a, b) -> a.id().compareTo(b.id()))
                .limit(limit)
                .toList();
    }

    public synchronized boolean addNote(String id, String text) {
        Customer c = customers.get(id);
        if (c == null) {
            return false;
        }
        c.notes().add(text);
        return true;
    }

    public boolean delete(String id) {
        return customers.remove(id) != null;
    }
}
