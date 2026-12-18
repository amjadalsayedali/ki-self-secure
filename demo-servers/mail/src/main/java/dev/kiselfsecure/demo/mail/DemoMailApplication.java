package dev.kiselfsecure.demo.mail;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;

/**
 * Demo mail MCP server with an in-memory mailbox. Tools follow in T-07.
 */
@SpringBootApplication
public class DemoMailApplication {

    public static void main(String[] args) {
        SpringApplication.run(DemoMailApplication.class, args);
    }
}
