package com.eudistack.authorization.pdp.matrix;

import com.eudistack.authorization.pdp.matrix.MatrixLoadListener.Rejection;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Collection;
import java.util.Objects;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicReference;

/**
 * Reads the matrix from a file and reads it again every {@value #CHECK_INTERVAL_MS} ms on its own thread, so a
 * change applies to the next decision without a restart and no decision does file I/O.
 *
 * <p>A change is detected by the SHA-256 of the content, not by the modification time: a file read while being
 * written is rejected, and the finished one is still picked up. A missing or invalid file fails the construction;
 * later, it is rejected and the last valid matrix stays in force.
 */
public final class FileMatrixProvider implements MatrixProvider, AutoCloseable {

    static final long CHECK_INTERVAL_MS = 2000;

    private static final Logger LOG = LoggerFactory.getLogger(FileMatrixProvider.class);
    private static final String MISSING = "missing";

    private final Path path;
    private final MatrixParser parser;
    private final MatrixLoadListener listener;
    private final AtomicReference<MatrixSnapshot> current = new AtomicReference<>();
    private final ScheduledExecutorService scheduler;
    /** Digest of the last content seen, applied or rejected, so a rejected file is reported once. */
    private String lastSeenDigest;

    public FileMatrixProvider(Path path, Collection<String> requiredActionIds, MatrixLoadListener listener) {
        this.path = Objects.requireNonNull(path, "path");
        this.parser = new MatrixParser(requiredActionIds);
        this.listener = Objects.requireNonNull(listener, "listener");
        MatrixSnapshot initial = loadInitial();
        current.set(initial);
        lastSeenDigest = initial.sha256();
        notifyLoaded(initial);
        this.scheduler = Executors.newSingleThreadScheduledExecutor(task -> {
            Thread thread = new Thread(task, "authorization-matrix-reload");
            thread.setDaemon(true);
            return thread;
        });
        scheduler.scheduleWithFixedDelay(this::reloadSafely, CHECK_INTERVAL_MS, CHECK_INTERVAL_MS,
                TimeUnit.MILLISECONDS);
    }

    @Override
    public MatrixSnapshot current() {
        return current.get();
    }

    @Override
    public void close() {
        scheduler.shutdownNow();
    }

    synchronized void reloadIfChanged() {
        byte[] content;
        try {
            content = Files.readAllBytes(path);
        } catch (IOException e) {
            if (!MISSING.equals(lastSeenDigest)) {
                lastSeenDigest = MISSING;
                reject(Rejection.UNREADABLE, null, e);
            }
            return;
        }
        String digest = MatrixParser.sha256(content);
        if (digest.equals(lastSeenDigest)) {
            return;
        }
        // The digest is recorded once the content has an outcome, so a check that failed half way is retried.
        try {
            MatrixSnapshot reloaded = parser.parse(content);
            current.set(reloaded);
            lastSeenDigest = digest;
            notifyLoaded(reloaded);
        } catch (InvalidMatrixException e) {
            lastSeenDigest = digest;
            reject(Rejection.INVALID, digest, e);
        }
    }

    /** Anything thrown out of a scheduled task, an {@link Error} too, would silently cancel every later check. */
    void reloadSafely() {
        try {
            reloadIfChanged();
        } catch (RuntimeException | Error e) {
            LOG.error("Failed to check the authorization matrix {}", path, e);
        }
    }

    private MatrixSnapshot loadInitial() {
        try {
            return parser.parse(Files.readAllBytes(path));
        } catch (IOException e) {
            throw new InvalidMatrixException("Cannot read the authorization matrix " + path, e);
        }
    }

    private void notifyLoaded(MatrixSnapshot snapshot) {
        LOG.info("Loaded authorization matrix v{} from {} (sha256 {})",
                snapshot.matrix().version(), path, snapshot.sha256());
        try {
            listener.loaded(path.toString(), snapshot);
        } catch (RuntimeException e) {
            LOG.warn("The authorization matrix listener failed on a load", e);
        }
    }

    private void reject(Rejection rejection, String digest, Exception cause) {
        LOG.error("Rejected a change to the authorization matrix {}; keeping the previous rules: {}",
                path, cause.getMessage());
        try {
            listener.rejected(path.toString(), rejection, digest);
        } catch (RuntimeException e) {
            LOG.warn("The authorization matrix listener failed on a rejection", e);
        }
    }
}
