package com.gnm.ports;

import jakarta.enterprise.context.ApplicationScoped;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;

/** Production {@link ProcessRunner} backed by {@link ProcessBuilder} without shell invocation. */
@ApplicationScoped
public class DefaultProcessRunner implements ProcessRunner {

    private static final int MAX_CAPTURED_BYTES = 2 * 1024 * 1024;

    @Override
    public ProcessResult run(ProcessRequest request) throws IOException, InterruptedException {
        ProcessBuilder pb = new ProcessBuilder(request.command());
        if (!request.env().isEmpty()) {
            pb.environment().putAll(request.env());
        }
        if (request.workingDir() != null) {
            pb.directory(request.workingDir().toFile());
        }
        if (request.discardOutput()) {
            pb.redirectOutput(ProcessBuilder.Redirect.DISCARD);
            pb.redirectError(ProcessBuilder.Redirect.DISCARD);
        }

        Process process = pb.start();
        CompletableFuture<String> stdoutFuture =
                request.discardOutput()
                        ? CompletableFuture.completedFuture("")
                        : CompletableFuture.supplyAsync(
                                () -> readBounded(process.getInputStream()));
        CompletableFuture<String> stderrFuture =
                request.discardOutput()
                        ? CompletableFuture.completedFuture("")
                        : CompletableFuture.supplyAsync(
                                () -> readBounded(process.getErrorStream()));

        try {
            boolean finished = process.waitFor(request.timeout().toMillis(), TimeUnit.MILLISECONDS);
            if (!finished) {
                process.destroyForcibly();
                process.waitFor(2, TimeUnit.SECONDS);
                return new ProcessResult(
                        -1, true, awaitOutput(stdoutFuture), awaitOutput(stderrFuture));
            }
            return new ProcessResult(
                    process.exitValue(),
                    false,
                    awaitOutput(stdoutFuture),
                    awaitOutput(stderrFuture));
        } catch (InterruptedException e) {
            if (process.isAlive()) {
                process.destroyForcibly();
            }
            throw e;
        }
    }

    private static String awaitOutput(CompletableFuture<String> future) {
        try {
            return future.get(2, TimeUnit.SECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            return "";
        } catch (Exception e) {
            return "";
        }
    }

    private static String readBounded(InputStream in) {
        try (in) {
            ByteArrayOutputStream baos = new ByteArrayOutputStream();
            byte[] buf = new byte[4096];
            int total = 0;
            int n;
            while ((n = in.read(buf)) != -1) {
                if (total < MAX_CAPTURED_BYTES) {
                    int toWrite = Math.min(n, MAX_CAPTURED_BYTES - total);
                    baos.write(buf, 0, toWrite);
                    total += toWrite;
                }
            }
            return baos.toString(StandardCharsets.UTF_8);
        } catch (IOException e) {
            return "";
        }
    }
}
