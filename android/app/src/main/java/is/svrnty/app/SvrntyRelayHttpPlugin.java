package is.svrnty.app;

import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.URL;
import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import javax.net.ssl.HttpsURLConnection;

/**
 * Narrow native HTTPS POST bridge for the two experimental relay endpoints.
 * This deliberately is not a generic WebView HTTP proxy: scheme, host origin,
 * exact path, redirects, content type, timeouts, and response size are all
 * constrained here while platform HttpsURLConnection performs normal TLS
 * certificate and hostname validation.
 */
@CapacitorPlugin(name = "SvrntyRelayHttp")
public class SvrntyRelayHttpPlugin extends Plugin {
    private static final String DEFAULT_ALLOWED_ORIGIN = "https://svrnty.is";
    private static final int CONNECT_TIMEOUT_MS = 10_000;
    private static final int READ_TIMEOUT_MS = 15_000;
    private static final int MAX_RESPONSE_BYTES = 16_384;
    private final ExecutorService executor = Executors.newSingleThreadExecutor((runnable) -> {
        Thread thread = new Thread(runnable, "svrnty-relay-http");
        thread.setDaemon(true);
        return thread;
    });

    @PluginMethod
    public void postJson(PluginCall call) {
        String rawUrl = call.getString("url");
        String body = call.getString("body");
        String kind = call.getString("kind");
        String allowedOrigin = call.getString("allowedOrigin");
        if (rawUrl == null || body == null || kind == null) {
            call.reject("url, body, and kind are required");
            return;
        }

        URL url;
        try {
            url = new URL(rawUrl);
            validateEndpoint(url, kind);
            String authorizedOrigin = validateAllowedOrigin(allowedOrigin);
            if (!canonicalOrigin(url).equals(authorizedOrigin)) {
                throw new IllegalArgumentException("relay origin is not authorized for this client configuration");
            }
        } catch (Exception e) {
            call.reject("relay URL rejected: " + e.getMessage());
            return;
        }

        executor.execute(() -> {
            HttpsURLConnection conn = null;
            try {
                conn = (HttpsURLConnection) url.openConnection();
                conn.setRequestMethod("POST");
                conn.setInstanceFollowRedirects(false);
                conn.setConnectTimeout(CONNECT_TIMEOUT_MS);
                conn.setReadTimeout(READ_TIMEOUT_MS);
                conn.setDoOutput(true);
                conn.setRequestProperty("Content-Type", "application/json");
                conn.setRequestProperty("Accept", "application/json");
                byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
                conn.setFixedLengthStreamingMode(bytes.length);
                try (OutputStream out = conn.getOutputStream()) {
                    out.write(bytes);
                }

                int status = conn.getResponseCode();
                if (status >= 300 && status < 400) {
                    call.reject("relay redirect rejected: HTTP " + status);
                    return;
                }
                String contentType = conn.getHeaderField("Content-Type");
                if (contentType == null || !contentType.toLowerCase(Locale.ROOT).contains("application/json")) {
                    call.reject("relay returned non-JSON content-type " + (contentType == null ? "(missing)" : contentType));
                    return;
                }
                String length = conn.getHeaderField("Content-Length");
                if (length != null) {
                    try {
                        if (Long.parseLong(length) > MAX_RESPONSE_BYTES) {
                            call.reject("relay response exceeded 16384 bytes");
                            return;
                        }
                    } catch (NumberFormatException ignored) {}
                }

                InputStream stream = status >= 400 ? conn.getErrorStream() : conn.getInputStream();
                String responseBody = stream == null ? "" : new String(readCapped(stream), StandardCharsets.UTF_8);
                JSObject out = new JSObject()
                    .put("status", status)
                    .put("contentType", contentType)
                    .put("body", responseBody);
                call.resolve(out);
            } catch (Exception e) {
                call.reject("relay native HTTP failed: " + e.getMessage());
            } finally {
                if (conn != null) conn.disconnect();
            }
        });
    }

    private static byte[] readCapped(InputStream stream) throws IOException {
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        byte[] buffer = new byte[2048];
        int total = 0;
        int read;
        while ((read = stream.read(buffer)) != -1) {
            total += read;
            if (total > MAX_RESPONSE_BYTES) throw new IOException("relay response exceeded 16384 bytes");
            out.write(buffer, 0, read);
        }
        return out.toByteArray();
    }

    private static String rawPath(URL url) {
        String file = url.getFile();
        int queryAt = file.indexOf('?');
        return queryAt >= 0 ? file.substring(0, queryAt) : file;
    }

    private static void validateEndpoint(URL url, String kind) {
        if (!"https".equalsIgnoreCase(url.getProtocol())) throw new IllegalArgumentException("relay URL must use https");
        requireRemoteHost(url);
        if (url.getUserInfo() != null) throw new IllegalArgumentException("relay URL must not contain userinfo");
        if (url.getQuery() != null) throw new IllegalArgumentException("relay URL must not contain a query string");
        if (url.getRef() != null) throw new IllegalArgumentException("relay URL must not contain a fragment");
        String expectedPath;
        if ("invite".equals(kind)) expectedPath = "/api/relay";
        else if ("envelope".equals(kind)) expectedPath = "/api/relay/envelope";
        else throw new IllegalArgumentException("kind must be invite or envelope");
        if (!expectedPath.equals(rawPath(url))) throw new IllegalArgumentException("relay path must be exactly " + expectedPath);
    }

    private static String validateAllowedOrigin(String raw) throws Exception {
        String value = raw == null || raw.trim().isEmpty() ? DEFAULT_ALLOWED_ORIGIN : raw.trim();
        URL origin = new URL(value);
        if (!"https".equalsIgnoreCase(origin.getProtocol())) throw new IllegalArgumentException("allowed relay origin must use https");
        requireRemoteHost(origin);
        if (origin.getUserInfo() != null) throw new IllegalArgumentException("allowed relay origin must not contain userinfo");
        if (origin.getQuery() != null) throw new IllegalArgumentException("allowed relay origin must not contain a query string");
        if (origin.getRef() != null) throw new IllegalArgumentException("allowed relay origin must not contain a fragment");
        String path = rawPath(origin);
        if (path != null && !path.isEmpty() && !"/".equals(path)) {
            throw new IllegalArgumentException("allowed relay origin must be an origin, not a path");
        }
        return canonicalOrigin(origin);
    }

    private static void requireRemoteHost(URL url) {
        String host = url.getHost();
        if (host == null || host.isEmpty()) throw new IllegalArgumentException("relay URL host is empty");
        String normalized = host.toLowerCase(Locale.ROOT);
        if (normalized.startsWith("[") && normalized.endsWith("]")) normalized = normalized.substring(1, normalized.length() - 1);
        if ("localhost".equals(normalized) || normalized.endsWith(".localhost")
            || "127.0.0.1".equals(normalized) || "::1".equals(normalized)) {
            throw new IllegalArgumentException("loopback relay origins are not allowed");
        }
    }

    private static String canonicalOrigin(URL url) {
        String host = url.getHost().toLowerCase(Locale.ROOT);
        if (host.contains(":") && !host.startsWith("[")) host = "[" + host + "]";
        int port = url.getPort();
        String suffix = port == -1 || port == 443 ? "" : ":" + port;
        return "https://" + host + suffix;
    }
}
