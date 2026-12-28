package com.eudistack.authorization.pdp;

import com.tngtech.archunit.core.domain.JavaClasses;
import com.tngtech.archunit.core.importer.ClassFileImporter;
import com.tngtech.archunit.core.importer.ImportOption;
import com.tngtech.archunit.lang.ArchRule;
import org.junit.jupiter.api.Test;

import static com.tngtech.archunit.lang.syntax.ArchRuleDefinition.classes;
import static org.assertj.core.api.Assertions.assertThatCode;

class ArchitectureTest {

    @Test
    void productionClasses_dependencies_areOnlyTheJdkJacksonAndSlf4j() {
        // Arrange
        JavaClasses production = new ClassFileImporter()
                .withImportOption(ImportOption.Predefined.DO_NOT_INCLUDE_TESTS)
                .importPackages("com.eudistack.authorization.pdp");
        ArchRule rule = classes().should().onlyDependOnClassesThat().resideInAnyPackage(
                "com.eudistack.authorization.pdp..", "java..", "com.fasterxml.jackson..", "org.slf4j..");

        // Act & Assert
        assertThatCode(() -> rule.check(production)).doesNotThrowAnyException();
    }
}
