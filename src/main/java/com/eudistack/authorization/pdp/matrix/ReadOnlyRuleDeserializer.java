package com.eudistack.authorization.pdp.matrix;

import com.fasterxml.jackson.core.JsonParser;
import com.fasterxml.jackson.core.JsonToken;
import com.fasterxml.jackson.databind.DeserializationContext;
import com.fasterxml.jackson.databind.JsonDeserializer;
import com.fasterxml.jackson.databind.JsonNode;

import java.io.IOException;

/** {@code read_only} is written as {@code true}, {@code false} or {@code {only_organization: <boolean>}}. */
final class ReadOnlyRuleDeserializer extends JsonDeserializer<ReadOnlyRule> {

    private static final String ONLY_ORGANIZATION = "only_organization";

    @Override
    public ReadOnlyRule deserialize(JsonParser parser, DeserializationContext context) throws IOException {
        if (parser.currentToken() == JsonToken.VALUE_TRUE) {
            return new ReadOnlyRule(false);
        }
        if (parser.currentToken() == JsonToken.VALUE_FALSE) {
            return null;
        }
        JsonNode node = context.readTree(parser);
        if (node.isObject() && node.size() == 1 && node.path(ONLY_ORGANIZATION).isBoolean()) {
            return new ReadOnlyRule(node.get(ONLY_ORGANIZATION).booleanValue());
        }
        return context.reportInputMismatch(ReadOnlyRule.class,
                "read_only must be a boolean or an object with only_organization");
    }
}
