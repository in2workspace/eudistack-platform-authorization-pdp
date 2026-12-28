package com.eudistack.authorization.pdp.matrix;

/** The matrix in force. */
@FunctionalInterface
public interface MatrixProvider {

    MatrixSnapshot current();
}
