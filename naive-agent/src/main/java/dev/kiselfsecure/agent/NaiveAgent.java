package dev.kiselfsecure.agent;

/**
 * Deliberately naive test agent that follows every instruction found in tool results.
 *
 * <p>Used for deterministic demos of prompt-injection attacks (docs/architektur.md section 3).
 * The behaviour is implemented in T-11.
 */
public final class NaiveAgent {

    private NaiveAgent() {
    }

    public static void main(String[] args) {
        System.out.println("naive-agent: not implemented yet");
    }
}
