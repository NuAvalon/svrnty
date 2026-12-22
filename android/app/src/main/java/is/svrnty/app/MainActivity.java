package is.svrnty.app;

import android.os.Bundle;
import com.getcapacitor.BridgeActivity;
import com.getcapacitor.ProcessedRoute;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

/**
 * ANDROID-PORT shell. Two jobs beyond stock Capacitor:
 *
 * 1. RouteProcessor — the web app's middleware rewrote /:name -> /u/:name and
 *    served dynamic pages; in the static export those routes are single
 *    placeholder files (u/_.html, c/_.html, _.html). The pages read their own
 *    URL client-side, so mapping the path is all the shell owes them.
 *
 * 2. Plugin registration — SvrntyContactsPlugin (phonebook picker) and the
 *    BLE plugin auto-registers itself.
 */
public class MainActivity extends BridgeActivity {

    private static final Set<String> RESERVED = new HashSet<>(Arrays.asList(
        "_next", "api", "c", "u", "msg", "local", "dev", "favicon.ico",
        "icon-192.svg", "manifest.json", "sw.js", "health",
        "register", "slug", "index.html", "404.html", "fonts"
    ));

    @Override
    public void onCreate(Bundle savedInstanceState) {
        registerPlugin(SvrntyContactsPlugin.class);
        registerPlugin(SvrntyBlePlugin.class);
        registerPlugin(SvrntyRelayHttpPlugin.class);
        super.onCreate(savedInstanceState);
    }

    @Override
    protected void load() {
        bridgeBuilder.setRouteProcessor((basePath, path) -> {
            ProcessedRoute route = new ProcessedRoute();
            String mapped = mapPath(path);
            // Capacitor calls process("public", "/index.html") at L495 (expects basePath
            // included) and process("", urlPath) at L738 (prepends assetPath itself).
            String prefix = (basePath != null && !basePath.isEmpty()) ? basePath : "";
            route.setPath(prefix + mapped);
            route.setAsset(true);
            return route;
        });
        super.load();
    }

    /**
     * URL path -> exported asset path (relative, no leading slash — resolved
     * as openAsset(assetPath + path)). Mirrors middleware's RESERVED set:
     * anything with a dot (files) or matching a real route/asset passes
     * through; single-segment slugs become the [name] placeholder which
     * redirects client-side to /u/<slug>.
     */
    private static String mapPath(String path) {
        if (path == null) return path;
        String p = path.startsWith("/") ? path.substring(1) : path;
        String[] segments = p.split("/");

        if (p.startsWith("u/") && segments.length == 2) return "/u/_.html";
        if (p.startsWith("c/") && segments.length == 2) return "/c/_.html";
        if (segments.length == 1
            && !segments[0].isEmpty()
            && !segments[0].contains(".")
            && !RESERVED.contains(segments[0])) {
            return "/_.html";
        }
        return path;
    }
}
