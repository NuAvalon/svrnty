package is.svrnty.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Method;
import org.junit.Test;

public class SvrntyBlePluginTest {
    private static int durationUnits(SvrntyBlePlugin plugin, long windowEndMs) {
        try {
            Method method = SvrntyBlePlugin.class.getDeclaredMethod("hardwareDurationUnits", long.class);
            method.setAccessible(true);
            return (Integer) method.invoke(plugin, windowEndMs);
        } catch (ReflectiveOperationException e) {
            throw new AssertionError(e);
        }
    }

    @Test
    public void hardwareAdvertisingDurationUsesTenMillisecondUnits() {
        SvrntyBlePlugin plugin = new SvrntyBlePlugin();
        long now = System.currentTimeMillis();
        int fiveMinuteUnits = durationUnits(plugin, now + 300_000L);
        assertTrue("five-minute window should use about 30000 units, got " + fiveMinuteUnits,
            fiveMinuteUnits >= 29_999 && fiveMinuteUnits <= 30_000);
    }

    @Test
    public void hardwareAdvertisingDurationClampsToPlatformRange() {
        SvrntyBlePlugin plugin = new SvrntyBlePlugin();
        long now = System.currentTimeMillis();
        assertEquals(1, durationUnits(plugin, now - 1_000L));
        assertEquals(1, durationUnits(plugin, now));
        int nearMaximum = durationUnits(plugin, System.currentTimeMillis() + 655_350L);
        assertTrue("near-maximum duration should remain in platform range, got " + nearMaximum,
            nearMaximum > 65_400 && nearMaximum <= 65_535);
        assertEquals(65_535, durationUnits(plugin, now + 3_600_000L));
    }
}
