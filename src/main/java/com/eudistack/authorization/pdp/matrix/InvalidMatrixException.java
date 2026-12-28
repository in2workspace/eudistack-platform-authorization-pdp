package com.eudistack.authorization.pdp.matrix;

/** The matrix cannot be read or is not safe to decide with. */
public class InvalidMatrixException extends RuntimeException {

    private static final long serialVersionUID = 1L;

    public InvalidMatrixException(String message) {
        super(message);
    }

    public InvalidMatrixException(String message, Throwable cause) {
        super(message, cause);
    }
}
