package dev.kiselfsecure.gateway.support;

/** Invalid configuration: the gateway refuses to start (architektur.md §5.3). */
public class InvalidConfigException extends RuntimeException {

    public InvalidConfigException(String message) {
        super(message);
    }
}
