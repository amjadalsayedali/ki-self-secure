package dev.kiselfsecure.gateway;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.WebApplicationType;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.builder.SpringApplicationBuilder;

/**
 * KI Self-Secure gateway: an MCP firewall between AI agents and MCP servers.
 *
 * <p>Modular monolith; the packages below this one follow docs/architektur.md section 3.
 * With a command as first argument ({@code audit verify}, {@code audit export},
 * {@code pin snapshot <upstream>}) it runs that command without a web server and exits.
 */
@SpringBootApplication
public class GatewayApplication {

    public static void main(String[] args) {
        if (args.length > 0 && GatewayCommands.isCommand(args[0])) {
            System.exit(SpringApplication.exit(new SpringApplicationBuilder(GatewayApplication.class)
                    .web(WebApplicationType.NONE)
                    .properties("kss.command-mode=true", "spring.main.banner-mode=off", "logging.level.root=WARN")
                    .run(args)));
        }
        SpringApplication.run(GatewayApplication.class, args);
    }
}
