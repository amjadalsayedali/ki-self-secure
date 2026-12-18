package dev.kiselfsecure.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * KI Self-Secure gateway: an MCP firewall between AI agents and MCP servers.
 *
 * <p>Modular monolith; the packages below this one follow docs/architektur.md section 3.
 */
@SpringBootApplication
public class GatewayApplication {

    public static void main(String[] args) {
        SpringApplication.run(GatewayApplication.class, args);
    }
}
