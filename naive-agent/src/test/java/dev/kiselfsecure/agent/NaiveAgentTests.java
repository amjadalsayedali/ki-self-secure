package dev.kiselfsecure.agent;

import static org.assertj.core.api.Assertions.assertThatNoException;

import org.junit.jupiter.api.Test;

class NaiveAgentTests {

    @Test
    void mainRuns() {
        assertThatNoException().isThrownBy(() -> NaiveAgent.main(new String[0]));
    }
}
