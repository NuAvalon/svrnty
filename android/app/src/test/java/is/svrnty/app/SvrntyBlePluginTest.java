package is.svrnty.app;

import static org.junit.Assert.assertEquals;
import static org.junit.Assert.assertThrows;
import static org.junit.Assert.assertTrue;

import java.lang.reflect.Method;
import org.json.JSONObject;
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

    @Test
    public void windowDurationDefaultsWhenAbsent() {
        assertEquals(300_000L, SvrntyBlePlugin.decodeWindowDurationValue(null));
        assertEquals(300_000L, SvrntyBlePlugin.decodeWindowDurationValue(JSONObject.NULL));
    }

    @Test
    public void windowDurationAcceptsIntegerLongAndIntegralDouble() {
        assertEquals(10_000L, SvrntyBlePlugin.decodeWindowDurationValue(Integer.valueOf(10_000)));
        assertEquals(2_147_483_648L, SvrntyBlePlugin.decodeWindowDurationValue(Long.valueOf(2_147_483_648L)));
        assertEquals(60_000L, SvrntyBlePlugin.decodeWindowDurationValue(Double.valueOf(60_000.0)));
    }

    @Test
    public void windowDurationRejectsInvalidValues() {
        assertThrows(IllegalArgumentException.class, () -> SvrntyBlePlugin.decodeWindowDurationValue(Integer.valueOf(0)));
        assertThrows(IllegalArgumentException.class, () -> SvrntyBlePlugin.decodeWindowDurationValue(Integer.valueOf(-1)));
        assertThrows(IllegalArgumentException.class, () -> SvrntyBlePlugin.decodeWindowDurationValue(Double.valueOf(10.5)));
        assertThrows(IllegalArgumentException.class, () -> SvrntyBlePlugin.decodeWindowDurationValue(Double.valueOf(Double.NaN)));
        assertThrows(IllegalArgumentException.class, () -> SvrntyBlePlugin.decodeWindowDurationValue("10000"));
    }

    @Test
    public void inboxQueueRejectsOversizedEnvelopeAndCountsDrop() {
        SvrntyBlePlugin.InboxQueue queue = new SvrntyBlePlugin.InboxQueue();
        byte[] oversized = new byte[SvrntyBlePlugin.InboxQueue.MAX_PAYLOAD_BYTES + 1];
        assertEquals(false, queue.enqueue(oversized, "peer", 1_000L));
        assertEquals(0, queue.size());
        assertEquals(1, queue.droppedCount());

        byte[] maximum = new byte[SvrntyBlePlugin.InboxQueue.MAX_PAYLOAD_BYTES];
        assertEquals(true, queue.enqueue(maximum, "peer", 1_000L));
        assertEquals(1, queue.size());
    }

    @Test
    public void inboxQueueIsFifoAndDropsOldestWhenFull() {
        SvrntyBlePlugin.InboxQueue queue = new SvrntyBlePlugin.InboxQueue();
        for (int i = 0; i < SvrntyBlePlugin.InboxQueue.MAX_ENVELOPES + 2; i++) {
            assertEquals(true, queue.enqueue(new byte[] {(byte) i}, "peer", i));
        }
        assertEquals(SvrntyBlePlugin.InboxQueue.MAX_ENVELOPES, queue.size());
        assertEquals(2, queue.droppedCount());
        SvrntyBlePlugin.ReceivedEnvelope first = queue.poll();
        assertEquals(2, first.payload[0] & 0xff);
        assertEquals(2, first.receivedAtMs);
    }

    @Test
    public void sightingStorePrunesTtlAndBoundsEntries() {
        SvrntyBlePlugin.SightingStore store = new SvrntyBlePlugin.SightingStore();
        byte[] oldAlias = new byte[] {1, 2, 3, 4, 5, 6, 7, 8};
        byte[] freshAlias = new byte[] {8, 7, 6, 5, 4, 3, 2, 1};
        store.insert(oldAlias, -70, 10_000L);
        store.insert(freshAlias, -50, 69_999L);
        assertEquals(2, store.snapshot(69_999L).size());
        assertEquals(1, store.snapshot(70_001L).size());
        assertEquals(-50, store.snapshot(70_001L).get(0).rssi);

        for (int i = 0; i < SvrntyBlePlugin.SightingStore.MAX_ENTRIES + 4; i++) {
            byte[] alias = new byte[] {(byte) i, 0, 0, 0, 0, 0, 0, 1};
            store.insert(alias, -40, 80_000L);
        }
        assertEquals(SvrntyBlePlugin.SightingStore.MAX_ENTRIES, store.snapshot(80_000L).size());
    }

    @Test
    public void scheduleStepSelectsDueRotationAndNextBoundary() {
        java.util.List<SvrntyBlePlugin.AliasRotation> schedule = java.util.Arrays.asList(
            new SvrntyBlePlugin.AliasRotation(10_000L, new byte[8]),
            new SvrntyBlePlugin.AliasRotation(20_000L, new byte[8]),
            new SvrntyBlePlugin.AliasRotation(30_000L, new byte[8])
        );
        SvrntyBlePlugin.ScheduleStep step = SvrntyBlePlugin.selectNextScheduleStep(10_000L, schedule, 10_000L);
        assertEquals(false, step.exhausted);
        assertEquals(0, step.dueIndex);
        assertEquals(20_000L, step.nextAtMs);
        assertEquals(20_000L, step.dueWindowEndMs);
    }

    @Test
    public void scheduleStepSkipsToLatestLiveRotationWhenWakeIsLate() {
        java.util.List<SvrntyBlePlugin.AliasRotation> schedule = java.util.Arrays.asList(
            new SvrntyBlePlugin.AliasRotation(10_000L, new byte[8]),
            new SvrntyBlePlugin.AliasRotation(20_000L, new byte[8]),
            new SvrntyBlePlugin.AliasRotation(30_000L, new byte[8])
        );
        SvrntyBlePlugin.ScheduleStep step = SvrntyBlePlugin.selectNextScheduleStep(29_500L, schedule, 10_000L);
        assertEquals(false, step.exhausted);
        assertEquals(1, step.dueIndex);
        assertEquals(30_000L, step.nextAtMs);
    }

    @Test
    public void scheduleStepReportsExhaustionAfterFinalWindow() {
        java.util.List<SvrntyBlePlugin.AliasRotation> schedule = java.util.Arrays.asList(
            new SvrntyBlePlugin.AliasRotation(10_000L, new byte[8]),
            new SvrntyBlePlugin.AliasRotation(20_000L, new byte[8])
        );
        SvrntyBlePlugin.ScheduleStep before = SvrntyBlePlugin.selectNextScheduleStep(29_999L, schedule, 10_000L);
        assertEquals(false, before.exhausted);
        assertEquals(1, before.dueIndex);
        assertEquals(30_000L, before.nextAtMs);
        SvrntyBlePlugin.ScheduleStep after = SvrntyBlePlugin.selectNextScheduleStep(30_000L, schedule, 10_000L);
        assertEquals(true, after.exhausted);
    }


}
