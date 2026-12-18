package dev.kiselfsecure.gateway.upstream;

/** The upstream could not be reached or answered with something unusable. */
public class UpstreamException extends RuntimeException {

    public UpstreamException(String message) {
        super(message);
    }

    public UpstreamException(String message, Throwable cause) {
        super(message, cause);
    }
}
