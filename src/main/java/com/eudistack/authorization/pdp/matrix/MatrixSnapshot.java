package com.eudistack.authorization.pdp.matrix;

/** A validated matrix with the SHA-256, in hexadecimal, of the content it was read from. */
public record MatrixSnapshot(AuthorizationMatrix matrix, String sha256) {
}
