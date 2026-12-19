package dev.kiselfsecure.demo.crm;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.boot.context.properties.ConfigurationPropertiesScan;

@SpringBootApplication(scanBasePackages = {"dev.kiselfsecure.demo.crm", "dev.kiselfsecure.demo.mcp"})
@ConfigurationPropertiesScan({"dev.kiselfsecure.demo.crm", "dev.kiselfsecure.demo.mcp"})
public class DemoCrmApplication {

    public static void main(String[] args) {
        SpringApplication.run(DemoCrmApplication.class, args);
    }
}
