package is.svrnty.app;

import static org.junit.Assert.assertTrue;
import static org.junit.Assert.fail;

import java.lang.reflect.InvocationTargetException;
import java.lang.reflect.Method;
import java.net.URL;
import org.junit.Test;

public class SvrntyRelayHttpPluginTest {
    private static final Method VALIDATE_ENDPOINT = endpointMethod();
    private static final Method VALIDATE_ALLOWED_ORIGIN = allowedOriginMethod();

    private static Method endpointMethod() {
        try {
            Method method = SvrntyRelayHttpPlugin.class.getDeclaredMethod("validateEndpoint", URL.class, String.class);
            method.setAccessible(true);
            return method;
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static Method allowedOriginMethod() {
        try {
            Method method = SvrntyRelayHttpPlugin.class.getDeclaredMethod("validateAllowedOrigin", String.class);
            method.setAccessible(true);
            return method;
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    private static String endpointError(String url, String kind) {
        try {
            VALIDATE_ENDPOINT.invoke(null, new URL(url), kind);
            return null;
        } catch (InvocationTargetException e) {
            return e.getCause().getMessage();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static String allowedOriginError(String origin) {
        try {
            VALIDATE_ALLOWED_ORIGIN.invoke(null, origin);
            return null;
        } catch (InvocationTargetException e) {
            return e.getCause().getMessage();
        } catch (Exception e) {
            throw new AssertionError(e);
        }
    }

    private static void expectRejected(String url, String kind, String expected) {
        String error = endpointError(url, kind);
        if (error == null) fail("expected rejection containing " + expected);
        assertTrue(error, error.contains(expected));
    }

    @Test
    public void acceptsOnlyTheExactEndpointForEachKind() throws Exception {
        VALIDATE_ENDPOINT.invoke(null, new URL("https://svrnty.is/api/relay"), "invite");
        VALIDATE_ENDPOINT.invoke(null, new URL("https://relay.example.net/api/relay/envelope"), "envelope");
        expectRejected("https://svrnty.is/api/relay/envelope", "invite", "exactly /api/relay");
        expectRejected("https://svrnty.is/api/relay", "envelope", "exactly /api/relay/envelope");
        expectRejected("https://svrnty.is/api/relay/anything", "invite", "exactly /api/relay");
        expectRejected("https://svrnty.is/api/relay%2Fenvelope", "envelope", "exactly /api/relay/envelope");
    }

    @Test
    public void rejectsNonHttpsLoopbackUserinfoQueryFragmentAndUnknownKind() {
        expectRejected("http://svrnty.is/api/relay", "invite", "must use https");
        expectRejected("https://localhost/api/relay", "invite", "loopback");
        expectRejected("https://127.0.0.1/api/relay", "invite", "loopback");
        expectRejected("https://[::1]/api/relay", "invite", "loopback");
        expectRejected("https://user:pass@svrnty.is/api/relay", "invite", "userinfo");
        expectRejected("https://svrnty.is/api/relay?x=1", "invite", "query string");
        expectRejected("https://svrnty.is/api/relay#x", "invite", "fragment");
        expectRejected("https://svrnty.is/api/relay", "other", "kind must be invite or envelope");
    }

    @Test
    public void validatesAllowedOriginAsNonLoopbackHttpsOriginOnly() throws Exception {
        String defaultOrigin = (String) VALIDATE_ALLOWED_ORIGIN.invoke(null, (Object) null);
        assertTrue(defaultOrigin.equals("https://svrnty.is"));
        String selfHosted = (String) VALIDATE_ALLOWED_ORIGIN.invoke(null, "https://relay.example.net");
        assertTrue(selfHosted.equals("https://relay.example.net"));
        assertTrue(allowedOriginError("http://relay.example.net").contains("must use https"));
        assertTrue(allowedOriginError("https://localhost").contains("loopback"));
        assertTrue(allowedOriginError("https://127.0.0.1").contains("loopback"));
        assertTrue(allowedOriginError("https://user@relay.example.net").contains("userinfo"));
        assertTrue(allowedOriginError("https://relay.example.net/api").contains("origin, not a path"));
        assertTrue(allowedOriginError("https://relay.example.net?x=1").contains("query string"));
        assertTrue(allowedOriginError("https://relay.example.net#x").contains("fragment"));
    }
}
