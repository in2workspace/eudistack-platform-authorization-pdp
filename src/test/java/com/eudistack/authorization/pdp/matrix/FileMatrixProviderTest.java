package com.eudistack.authorization.pdp.matrix;

import com.eudistack.authorization.pdp.Scope;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.FileTime;
import java.time.Duration;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import static com.eudistack.authorization.pdp.Fixtures.ISSUER_ACTIONS;
import static com.eudistack.authorization.pdp.Fixtures.edit;
import static com.eudistack.authorization.pdp.Fixtures.platformMatrix;
import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.catchThrowable;

class FileMatrixProviderTest {

    private static final String R1 = "    name: Revoke an attestation\n    writes: true\n    scope: { platform_admin: "
            + "any_organization, tenant_admin: any_organization, organization_admin: own_organization";

    @TempDir
    Path dir;

    private final RecordingListener listener = new RecordingListener();

    private static String relaxed() {
        return edit(platformMatrix(), R1, R1.replace("organization_admin: own_organization", "organization_admin: deny"));
    }

    private static Scope revokeScope(FileMatrixProvider provider) {
        return provider.current().matrix().action("R1").orElseThrow().scopeOf("organization_admin");
    }

    private Path file() {
        return dir.resolve("authorization-matrix.yaml");
    }

    private FileMatrixProvider providerOf(String content) throws IOException {
        Files.writeString(file(), content);
        return new FileMatrixProvider(file(), ISSUER_ACTIONS, listener);
    }

    @Nested
    @DisplayName("Startup")
    class Startup {

        @Test
        void constructor_validFile_loadsItAndTellsTheListener() throws IOException {
            // Arrange
            String content = platformMatrix();

            // Act
            try (FileMatrixProvider provider = providerOf(content)) {
                // Assert
                assertThat(revokeScope(provider)).isEqualTo(Scope.OWN_ORGANIZATION);
                assertThat(listener.events).containsExactly("loaded " + provider.current().sha256());
            }
        }

        @Test
        void constructor_invalidFile_fails() throws IOException {
            // Arrange
            Files.writeString(file(), "version: 1\nuser_types: {}\n");

            // Act & Assert
            assertThatThrownBy(() -> new FileMatrixProvider(file(), ISSUER_ACTIONS, listener))
                    .isInstanceOf(InvalidMatrixException.class);
        }

        @Test
        void constructor_missingFile_fails() {
            // Arrange
            Path absent = dir.resolve("absent.yaml");

            // Act & Assert
            assertThatThrownBy(() -> new FileMatrixProvider(absent, ISSUER_ACTIONS, listener))
                    .isInstanceOf(InvalidMatrixException.class);
        }
    }

    @Nested
    @DisplayName("Reload")
    class Reload {

        @Test
        void reloadIfChanged_validChange_appliesAndTellsTheListener() throws IOException {
            try (FileMatrixProvider provider = providerOf(platformMatrix())) {
                // Arrange
                Files.writeString(file(), relaxed());

                // Act
                provider.reloadIfChanged();

                // Assert
                assertThat(revokeScope(provider)).isEqualTo(Scope.DENY);
                assertThat(listener.events).hasSize(2).last().isEqualTo("loaded " + provider.current().sha256());
            }
        }

        @Test
        void reloadIfChanged_sameModificationTime_detectsTheChangeByContent() throws IOException {
            try (FileMatrixProvider provider = providerOf(platformMatrix())) {
                // Arrange
                FileTime modified = Files.getLastModifiedTime(file());
                Files.writeString(file(), platformMatrix().substring(0, platformMatrix().length() / 2));
                Files.setLastModifiedTime(file(), modified);
                provider.reloadIfChanged();
                Files.writeString(file(), relaxed());
                Files.setLastModifiedTime(file(), modified);

                // Act
                provider.reloadIfChanged();

                // Assert
                assertThat(revokeScope(provider)).isEqualTo(Scope.DENY);
            }
        }

        @Test
        void reloadIfChanged_invalidChange_keepsThePreviousMatrixAndReportsItOnce() throws IOException {
            try (FileMatrixProvider provider = providerOf(platformMatrix())) {
                // Arrange
                MatrixSnapshot before = provider.current();
                Files.writeString(file(), "version: 1\n");

                // Act
                provider.reloadIfChanged();
                provider.reloadIfChanged();

                // Assert
                assertThat(provider.current()).isSameAs(before);
                assertThat(listener.events).hasSize(2).last().asString().startsWith("rejected INVALID ");
            }
        }

        @Test
        void reloadIfChanged_fileRemoved_keepsThePreviousMatrixAndReportsItOnce() throws IOException {
            try (FileMatrixProvider provider = providerOf(platformMatrix())) {
                // Arrange
                Files.delete(file());

                // Act
                provider.reloadIfChanged();
                provider.reloadIfChanged();

                // Assert
                assertThat(revokeScope(provider)).isEqualTo(Scope.OWN_ORGANIZATION);
                assertThat(listener.events).hasSize(2).last().isEqualTo("rejected UNREADABLE null");
            }
        }

        @Test
        void reloadIfChanged_failingListener_stillAppliesTheChange() throws IOException {
            // Arrange
            Files.writeString(file(), platformMatrix());
            MatrixLoadListener failing = new MatrixLoadListener() {
                @Override
                public void loaded(String source, MatrixSnapshot snapshot) {
                    throw new IllegalStateException("audit down");
                }

                @Override
                public void rejected(String source, Rejection rejection, String sha256) {
                    throw new IllegalStateException("audit down");
                }
            };
            try (FileMatrixProvider provider = new FileMatrixProvider(file(), ISSUER_ACTIONS, failing)) {
                Files.writeString(file(), relaxed());

                // Act
                provider.reloadIfChanged();

                // Assert
                assertThat(revokeScope(provider)).isEqualTo(Scope.DENY);
            }
        }

        @Test
        void reloadSafely_errorDuringACheck_doesNotEscapeAndLaterChangesStillApply() throws IOException {
            // Arrange
            Files.writeString(file(), platformMatrix());
            MatrixLoadListener broken = new MatrixLoadListener() {
                @Override
                public void loaded(String source, MatrixSnapshot snapshot) {
                    // Only the rejection fails.
                }

                @Override
                public void rejected(String source, Rejection rejection, String sha256) {
                    throw new StackOverflowError("audit client");
                }
            };
            try (FileMatrixProvider provider = new FileMatrixProvider(file(), ISSUER_ACTIONS, broken)) {
                Files.writeString(file(), "version: 1\n");

                // Act
                Throwable escaped = catchThrowable(provider::reloadSafely);
                Files.writeString(file(), relaxed());
                provider.reloadSafely();

                // Assert
                assertThat(escaped).isNull();
                assertThat(revokeScope(provider)).isEqualTo(Scope.DENY);
            }
        }

        @Test
        void scheduledCheck_changedFile_appliesWithinTheIntervalWithoutRestart()
                throws IOException, InterruptedException {
            try (FileMatrixProvider provider = providerOf(platformMatrix())) {
                // Arrange
                long deadline = System.nanoTime()
                        + Duration.ofMillis(FileMatrixProvider.CHECK_INTERVAL_MS * 2).toNanos();

                // Act
                Files.writeString(file(), relaxed());
                while (revokeScope(provider) != Scope.DENY && System.nanoTime() < deadline) {
                    Thread.sleep(50);
                }

                // Assert
                assertThat(revokeScope(provider)).isEqualTo(Scope.DENY);
            }
        }
    }

    private static final class RecordingListener implements MatrixLoadListener {

        private final List<String> events = new CopyOnWriteArrayList<>();

        @Override
        public void loaded(String source, MatrixSnapshot snapshot) {
            events.add("loaded " + snapshot.sha256());
        }

        @Override
        public void rejected(String source, Rejection rejection, String sha256) {
            events.add("rejected " + rejection + " " + sha256);
        }
    }
}
