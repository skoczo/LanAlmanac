package com.gnm.fingerprint.probes;

import jakarta.enterprise.context.ApplicationScoped;
import java.io.BufferedReader;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.util.List;
import java.util.Locale;
import java.util.concurrent.TimeUnit;
import org.jboss.logging.Logger;

/**
 * Web Interface HTML {@code <title>} Extraction Probe.
 *
 * <p>Connects over HTTP/HTTPS to common administrative web management ports (80, 8080, 8000, 8123
 * Home Assistant, 443, 8443, 8006 Proxmox). Reads response payload (handling 200 OK, 401
 * Unauthorized, and 403 Forbidden pages). Extracts a bounded HTML {@code <title>} as a device
 * discovery hint. HTTPS uses the JVM trust store and hostname verification. Priority 90.
 */
@ApplicationScoped
public class HttpTitleProbe implements NetworkProbe {
    private static final Logger LOG = Logger.getLogger(HttpTitleProbe.class);
    private static final int MAX_HTML_CHARS = 8192;

    static String extractTitle(String html) {
        int open = indexOfTag(html, "<title>", 0);
        if (open < 0) return "";
        int start = open + "<title>".length();
        int end = indexOfTag(html, "</title>", start);
        return end < 0 ? "" : html.substring(start, end).trim();
    }

    private static int indexOfTag(String html, String tag, int from) {
        // Search for fixed-length literals without backtracking on incomplete titles.
        for (int i = from; i <= html.length() - tag.length(); i++) {
            if (html.regionMatches(true, i, tag, 0, tag.length())) return i;
        }
        return -1;
    }

    @Override
    public int getTimeoutMs() {
        return 3500;
    }

    @Override
    public int getPriority() {
        return 90;
    }

    @Override
    public void execute(ProbeContext context) throws Exception {
        List<Integer> httpPorts = List.of(80, 8080, 8000, 8123, 443, 8443, 8006);

        for (int port : httpPorts) {
            // Skip ports not present in open ports list if port scan results are populated
            if (!context.getOpenPorts().isEmpty() && !context.getOpenPorts().contains(port))
                continue;
            HttpURLConnection conn = null;
            try {
                boolean https = port == 443 || port == 8443 || port == 8006;
                String protocol = https ? "https" : "http";
                URL url =
                        new URI(protocol + "://" + context.getIpAddress() + ":" + port + "/")
                                .toURL();
                conn = (HttpURLConnection) url.openConnection();

                // Keep discovery scoped to the selected endpoint.
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(500);
                conn.setReadTimeout(500);
                conn.setRequestMethod("GET");
                conn.setRequestProperty("User-Agent", "GNM-Scanner/1.0");
                conn.connect();

                int code = conn.getResponseCode();
                // Process HTTP response body even on 401/403 status pages as they often contain
                // application title
                if (code == 200 || code == 401 || code == 403) {
                    InputStream body = code == 200 ? conn.getInputStream() : conn.getErrorStream();
                    if (body == null) continue;
                    StringBuilder html = new StringBuilder();
                    long readDeadlineNanos =
                            System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(1500);
                    try (BufferedReader in = new BufferedReader(new InputStreamReader(body))) {
                        char[] chunk = new char[1024];
                        int n;
                        while (html.length() < MAX_HTML_CHARS
                                && System.nanoTime() < readDeadlineNanos
                                && (n =
                                                in.read(
                                                        chunk,
                                                        0,
                                                        Math.min(
                                                                chunk.length,
                                                                MAX_HTML_CHARS - html.length())))
                                        != -1) {
                            html.append(chunk, 0, n);
                        }
                    }

                    String title = extractTitle(html.toString());
                    if (!title.isEmpty()
                            && !title.equalsIgnoreCase("LanAlmanac")
                            && !title.toLowerCase(Locale.ROOT).contains("network manager")) {
                        context.setResolvedHostname(title);
                        return;
                    }
                }
            } catch (Exception e) {
                LOG.debug("HTTP probe failed on port " + port, e);
            } finally {
                if (conn != null) {
                    conn.disconnect();
                }
            }
        }
    }
}
