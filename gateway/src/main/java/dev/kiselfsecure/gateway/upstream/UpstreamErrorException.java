package dev.kiselfsecure.gateway.upstream;

/** The upstream answered with a JSON-RPC error object. */
public class UpstreamErrorException extends UpstreamException {

    private final int code;

    public UpstreamErrorException(int code, String message) {
        super(message);
        this.code = code;
    }

    public int code() {
        return code;
    }
}
