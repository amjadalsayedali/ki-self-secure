package dev.kiselfsecure.demo.mail;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

/** Demo mail MCP server with an in-memory mailbox. Nothing ever leaves the process. */
@SpringBootApplication(scanBasePackages = {"dev.kiselfsecure.demo.mail", "dev.kiselfsecure.demo.mcp"})
@ConfigurationPropertiesScan({"dev.kiselfsecure.demo.mail", "dev.kiselfsecure.demo.mcp"})
public class DemoMailApplication {

    public static void main(String[] args) {
        SpringApplication.run(DemoMailApplication.class, args);
    }
}
