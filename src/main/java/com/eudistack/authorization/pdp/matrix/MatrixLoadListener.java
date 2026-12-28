package com.eudistack.authorization.pdp.matrix;

/**
 * Told of every load and rejection, so the service can audit policy changes. Called from the reload thread; what
 * it throws is logged and does not affect the matrix.
 */
public interface MatrixLoadListener {

    MatrixLoadListener NONE = new MatrixLoadListener() {
        @Override
        public void loaded(String source, MatrixSnapshot snapshot) {
            // Nothing to tell.
        }

        @Override
        public void rejected(String source, Rejection rejection, String sha256) {
            // Nothing to tell.
        }
    };

    enum Rejection {
        UNREADABLE,
        INVALID
    }

    void loaded(String source, MatrixSnapshot snapshot);

    /** @param sha256 digest of the rejected content; null when it could not be read */
    void rejected(String source, Rejection rejection, String sha256);
}
