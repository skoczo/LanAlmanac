package com.gnm.fingerprint.probes;

import jakarta.enterprise.context.ApplicationScoped;
import java.io.BufferedReader;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URI;
import java.net.URL;
import java.security.SecureRandom;
import java.security.cert.X509Certificate;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManager;
import javax.net.ssl.X509TrustManager;
import org.jboss.logging.Logger;

/**
 * Web Interface HTML {@code <title>} Extraction Probe.
 *
 * <p>Connects over HTTP/HTTPS to common administrative web management ports (80, 8080, 8000, 8123
 * Home Assistant, 443, 8443, 8006 Proxmox). Reads response payload (handling 200 OK, 401
 * Unauthorized, and 403 Forbidden pages). Extracts the HTML {@code <title>} tag content using regex
 * and assigns non-generic page titles as the target hostname. Priority 90.
 */
@ApplicationScoped
@SuppressWarnings({
    "java:S4830",
    "java:S5527"
}) // Permissive SSL required for LAN device discovery of self-signed HTTPS certificates
public class HttpTitleProbe implements NetworkProbe {
    private static final Logger LOG = Logger.getLogger(HttpTitleProbe.class);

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

                // Configure trust-all SSL context and permissive hostname verifier for HTTPS ports
                if (https && conn instanceof HttpsURLConnection) {
                    HttpsURLConnection httpsConn = (HttpsURLConnection) conn;
                    TrustManager[] trustAllCerts =
                            new TrustManager[] {
                                new X509TrustManager() {
                                    @Override
                                    public X509Certificate[] getAcceptedIssuers() {
                                        return new X509Certificate[0];
                                    }

                                    @Override
                                    public void checkClientTrusted(
                                            X509Certificate[] certs, String authType) {}

                                    @Override
                                    public void checkServerTrusted(
                                            X509Certificate[] certs, String authType) {}
                                }
                            };
                    SSLContext sc = SSLContext.getInstance("TLS");
                    sc.init(null, trustAllCerts, new SecureRandom());
                    httpsConn.setSSLSocketFactory(sc.getSocketFactory());
                    httpsConn.setHostnameVerifier((hostname, session) -> true);
                }

                conn.setConnectTimeout(500);
                conn.setReadTimeout(500);
                conn.setRequestMethod("GET");
                conn.setRequestProperty("User-Agent", "GNM-Scanner/1.0");
                conn.connect();

                int code = conn.getResponseCode();
                // Process HTTP response body even on 401/403 status pages as they often contain
                // application title
                if (code == 200 || code == 401 || code == 403) {
                    StringBuilder html = new StringBuilder();
                    long readDeadlineNanos =
                            System.nanoTime()
                                    + java.util.concurrent.TimeUnit.MILLISECONDS.toNanos(1500);
                    try (BufferedReader in =
                            new BufferedReader(new InputStreamReader(conn.getInputStream()))) {
                        char[] chunk = new char[1024];
                        int n;
                        while (System.nanoTime() < readDeadlineNanos
                                && (n = in.read(chunk)) != -1) {
                            html.append(chunk, 0, n);
                            if (html.length() > 8192) break; // Limit reading to first 8KB
                        }
                    } catch (Exception e) {
                        java.io.InputStream errStream = conn.getErrorStream();
                        if (errStream != null) {
                            try (BufferedReader err =
                                    new BufferedReader(new InputStreamReader(errStream))) {
                                char[] chunk = new char[1024];
                                int n;
                                while (System.nanoTime() < readDeadlineNanos
                                        && (n = err.read(chunk)) != -1) {
                                    html.append(chunk, 0, n);
                                    if (html.length() > 8192) break;
                                }
                            } catch (Exception errEx) {
                                LOG.debug("Could not read HTTP error stream", errEx);
                            }
                        }
                    }

                    // Match HTML <title> tag
                    Matcher m =
                            Pattern.compile(
                                            "<title>(.*?)</title>",
                                            Pattern.CASE_INSENSITIVE | Pattern.DOTALL)
                                    .matcher(html.toString());
                    if (m.find()) {
                        String title = m.group(1).trim();
                        // Ignore generic application titles
                        if (!title.isEmpty()
                                && !title.equalsIgnoreCase("LanAlmanac")
                                && !title.toLowerCase().contains("network manager")) {
                            context.setResolvedHostname(title);
                            return;
                        }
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
