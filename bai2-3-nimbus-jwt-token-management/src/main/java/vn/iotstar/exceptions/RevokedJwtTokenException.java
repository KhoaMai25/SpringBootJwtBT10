package vn.iotstar.exceptions;

public class RevokedJwtTokenException extends RuntimeException {
    public RevokedJwtTokenException(String message) {
        super(message);
    }
}
