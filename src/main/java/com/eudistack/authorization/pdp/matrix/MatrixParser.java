package com.eudistack.authorization.pdp.matrix;

import com.fasterxml.jackson.core.JsonLocation;
import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.DeserializationFeature;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.dataformat.yaml.YAMLFactory;

import java.io.IOException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.Collection;
import java.util.HexFormat;
import java.util.List;

/**
 * Reads and validates a matrix. Unknown and duplicated keys fail: a misspelt or repeated key read silently would
 * open what it was meant to restrict.
 */
public final class MatrixParser {

    private static final ObjectMapper YAML = new ObjectMapper(new YAMLFactory())
            .enable(DeserializationFeature.FAIL_ON_UNKNOWN_PROPERTIES)
            .enable(DeserializationFeature.FAIL_ON_TRAILING_TOKENS)
            .enable(JsonParser.Feature.STRICT_DUPLICATE_DETECTION);

    private final List<String> requiredActionIds;

    /** @param requiredActionIds the actions the service decides; a matrix without one of them is rejected */
    public MatrixParser(Collection<String> requiredActionIds) {
        this.requiredActionIds = List.copyOf(requiredActionIds);
    }

    public MatrixSnapshot parse(byte[] content) {
        AuthorizationMatrix matrix;
        try {
            matrix = YAML.readValue(content, AuthorizationMatrix.class);
        } catch (JsonProcessingException e) {
            // The full message of the parser quotes the file, which would end up in the log.
            throw new InvalidMatrixException(
                    "The matrix cannot be read" + position(e.getLocation()) + ": " + e.getOriginalMessage(), e);
        } catch (IOException | RuntimeException e) {
            throw new InvalidMatrixException("The matrix cannot be read: " + e.getMessage(), e);
        }
        if (matrix == null) {
            throw new InvalidMatrixException("The matrix is empty");
        }
        MatrixValidator.validate(matrix, requiredActionIds);
        return new MatrixSnapshot(matrix, sha256(content));
    }

    private static String position(JsonLocation location) {
        return location == null ? "" : " (line " + location.getLineNr() + ", column " + location.getColumnNr() + ")";
    }

    static String sha256(byte[] content) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(content));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 not available", e);
        }
    }
}
