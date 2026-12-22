package com.gnm.ports;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/** Seam for executing external OS processes with explicit arguments and timeouts. */
public interface ProcessRunner {

    record ProcessRequest(
            List<String> command,
            Map<String, String> env,
            Duration timeout,
            Path workingDir,
            boolean discardOutput) {

        public ProcessRequest {
            command = command == null ? List.of() : List.copyOf(command);
            env = env == null ? Map.of() : Map.copyOf(env);
            timeout = timeout == null ? Duration.ofSeconds(30) : timeout;
        }
    }

    record ProcessResult(int exitCode, boolean timedOut, String stdout, String stderr) {}

    ProcessResult run(ProcessRequest request) throws IOException, InterruptedException;
}
