package is.svrnty.app;

import android.Manifest;
import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothDevice;
import android.bluetooth.BluetoothGatt;
import android.bluetooth.BluetoothGattCharacteristic;
import android.bluetooth.BluetoothGattServer;
import android.bluetooth.BluetoothGattServerCallback;
import android.bluetooth.BluetoothGattService;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertisingSet;
import android.bluetooth.le.AdvertisingSetCallback;
import android.bluetooth.le.AdvertisingSetParameters;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanFilter;
import android.bluetooth.le.ScanResult;
import android.bluetooth.le.ScanSettings;
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.ParcelUuid;
import android.os.SystemClock;
import android.app.AlarmManager;
import android.app.PendingIntent;
import android.util.Base64;
import android.util.Log;
import androidx.core.content.ContextCompat;
import com.getcapacitor.JSArray;
import com.getcapacitor.JSObject;
import com.getcapacitor.Plugin;
import com.getcapacitor.PluginCall;
import com.getcapacitor.PluginMethod;
import com.getcapacitor.annotation.CapacitorPlugin;
import com.getcapacitor.annotation.Permission;
import com.getcapacitor.annotation.PermissionCallback;
import java.io.ByteArrayOutputStream;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.CopyOnWriteArraySet;

/**
 * ANDROID-PORT: BLE peripheral leg of the local (relay-less) transport.
 * Bytes move sealed; no crypto happens here. Presence rotation is user-started,
 * foreground-service backed, and each advertised alias also carries a hardware
 * advertising-set timeout so a frozen process cannot leave a stale alias on air.
 */
@CapacitorPlugin(
    name = "SvrntyBle",
    permissions = {
        @Permission(strings = {Manifest.permission.BLUETOOTH_ADVERTISE}, alias = "advertise"),
        @Permission(strings = {Manifest.permission.BLUETOOTH_CONNECT}, alias = "connect"),
        @Permission(strings = {Manifest.permission.BLUETOOTH_SCAN}, alias = "scan"),
        @Permission(strings = {Manifest.permission.POST_NOTIFICATIONS}, alias = "notifications"),
    }
)
public class SvrntyBlePlugin extends Plugin {
    private static final String TAG = "SvrntyBle";
    private static final long DEFAULT_WINDOW_DURATION_MS = 300_000L;
    private static final CopyOnWriteArraySet<SvrntyBlePlugin> pluginInstances = new CopyOnWriteArraySet<>();

    /** svrnty local-transport service. */
    public static final UUID SERVICE_UUID =
        UUID.fromString("5a7a0001-4f66-4e61-8f4d-8b7f3a1c2e55");
    /** Host outbox: peers READ this to pull a sealed blob. */
    public static final UUID CHAR_OUTBOX_UUID =
        UUID.fromString("5a7a0002-4f66-4e61-8f4d-8b7f3a1c2e55");
    /** Host inbox: peers WRITE this to deposit a framed blob. */
    public static final UUID CHAR_INBOX_UUID =
        UUID.fromString("5a7a0003-4f66-4e61-8f4d-8b7f3a1c2e55");

    private BluetoothGattServer gattServer;
    private BluetoothLeAdvertiser advertiser;
    private boolean advertising = false;
    private byte[] hostedPayload = new byte[0];
    private List<byte[]> hostedChunks = null;
    private final Map<String, Integer> outboxChunkPositions = new HashMap<>();
    private final Object hostingLock = new Object();
    private boolean hostActive = false;
    private boolean exhausted = false;
    private byte[] currentAliasBytes = null;
    private long currentWindowEndMs = 0;
    private int rotationCount = 0;
    private long hostGeneration = 0;
    private AdvertiseData activeAdvertiseData = null;
    private AdvertisingSetCallback activeSetCallback = null;
    private List<AliasRotation> activeAliasSchedule = new ArrayList<>();
    private long activeWindowDurationMs = DEFAULT_WINDOW_DURATION_MS;
    private int activeScheduleIndex = -1;
    private volatile long lastNotificationStopAtMs = 0;
    private final InboxQueue inboxQueue = new InboxQueue();
    private final SightingStore sightingStore = new SightingStore();
    private BluetoothLeScanner passiveScanner = null;
    private ScanCallback passiveScanCallback = null;
    private boolean passiveScanActive = false;
    private boolean foregroundServiceWanted = false;

    /** Per-remote-device deposit assembly (framed writes). */
    private final Map<String, ByteArrayOutputStream> inboxBuffers = new HashMap<>();
    private final Map<String, Integer> inboxExpected = new HashMap<>();

    @Override
    public void load() {
        pluginInstances.add(this);
    }

    static void stopHostingFromNotification() {
        for (SvrntyBlePlugin plugin : pluginInstances) plugin.handleNotificationStop();
    }

    static void onRotationTickFromService(long generation) {
        for (SvrntyBlePlugin plugin : pluginInstances) plugin.handleRotationTick(generation);
    }

    private void handleNotificationStop() {
        lastNotificationStopAtMs = System.currentTimeMillis();
        stopPassiveScanInternal(true);
        sightingStore.clear();
        inboxBuffers.clear();
        inboxExpected.clear();
        stopHostingTransport();
        notifyListeners(
            "stopFromNotification",
            new JSObject().put("atMs", lastNotificationStopAtMs),
            true
        );
    }

    private boolean missingBleHostPermissions() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.S) return false;
        return getContext().checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE)
                != PackageManager.PERMISSION_GRANTED
            || getContext().checkSelfPermission(Manifest.permission.BLUETOOTH_CONNECT)
                != PackageManager.PERMISSION_GRANTED;
    }

    private boolean missingNotificationPermission() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU
            && getContext().checkSelfPermission(Manifest.permission.POST_NOTIFICATIONS)
                != PackageManager.PERMISSION_GRANTED;
    }

    private boolean requestHostingPermissionsIfNeeded(PluginCall call, String callbackName) {
        if (!missingBleHostPermissions() && !missingNotificationPermission()) return false;
        requestAllPermissions(call, callbackName);
        call.setKeepAlive(true);
        return true;
    }

    @PluginMethod
    public void startHosting(PluginCall call) {
        if (requestHostingPermissionsIfNeeded(call, "startHostingPermitted")) return;
        doStartHosting(call);
    }

    @PermissionCallback
    private void startHostingPermitted(PluginCall call) {
        if (missingBleHostPermissions()) {
            call.reject("nearby devices permission is required for BLE hosting");
            return;
        }
        if (missingNotificationPermission()) {
            call.reject("notification permission is required for the local radio Stop control");
            return;
        }
        doStartHosting(call);
    }

    @PluginMethod
    public void startHostingChunks(PluginCall call) {
        if (requestHostingPermissionsIfNeeded(call, "startHostingChunksPermitted")) return;
        doStartHostingChunks(call);
    }

    @PermissionCallback
    private void startHostingChunksPermitted(PluginCall call) {
        if (missingBleHostPermissions()) {
            call.reject("nearby devices permission is required for BLE hosting");
            return;
        }
        if (missingNotificationPermission()) {
            call.reject("notification permission is required for the local radio Stop control");
            return;
        }
        doStartHostingChunks(call);
    }

    private byte[] decodeAlias(PluginCall call) throws IllegalArgumentException {
        String encoded = call.getString("aliasB64");
        if (encoded == null || encoded.length() == 0) return null;
        byte[] alias = Base64.decode(encoded, Base64.DEFAULT);
        if (alias.length != 8) throw new IllegalArgumentException("alias must decode to exactly 8 bytes");
        return alias;
    }

    static final class AliasRotation {
        final long startAtMs;
        final byte[] aliasBytes;

        AliasRotation(long startAtMs, byte[] aliasBytes) {
            this.startAtMs = startAtMs;
            this.aliasBytes = aliasBytes;
        }
    }

    static final class ReceivedEnvelope {
        final byte[] payload;
        final String fromDevice;
        final long receivedAtMs;

        ReceivedEnvelope(byte[] payload, String fromDevice, long receivedAtMs) {
            this.payload = payload;
            this.fromDevice = fromDevice;
            this.receivedAtMs = receivedAtMs;
        }
    }

    static final class InboxQueue {
        static final int MAX_ENVELOPES = 32;
        static final int MAX_PAYLOAD_BYTES = 65_536;
        private final ArrayDeque<ReceivedEnvelope> envelopes = new ArrayDeque<>();
        private int droppedCount = 0;

        synchronized boolean enqueue(byte[] payload, String fromDevice, long receivedAtMs) {
            if (payload == null || payload.length > MAX_PAYLOAD_BYTES) {
                droppedCount += 1;
                return false;
            }
            while (envelopes.size() >= MAX_ENVELOPES) {
                envelopes.pollFirst();
                droppedCount += 1;
            }
            envelopes.addLast(new ReceivedEnvelope(payload, fromDevice, receivedAtMs));
            return true;
        }

        synchronized ReceivedEnvelope poll() {
            return envelopes.pollFirst();
        }

        synchronized ArrayList<ReceivedEnvelope> drain() {
            ArrayList<ReceivedEnvelope> out = new ArrayList<>(envelopes);
            envelopes.clear();
            return out;
        }

        synchronized int size() {
            return envelopes.size();
        }

        synchronized int droppedCount() {
            return droppedCount;
        }

        synchronized void reject() {
            droppedCount += 1;
        }
    }

    static final class Sighting {
        final byte[] aliasBytes;
        final int rssi;
        final long seenAtMs;

        Sighting(byte[] aliasBytes, int rssi, long seenAtMs) {
            this.aliasBytes = aliasBytes;
            this.rssi = rssi;
            this.seenAtMs = seenAtMs;
        }
    }

    static final class SightingStore {
        static final int MAX_ENTRIES = 64;
        static final long TTL_MS = 60_000L;
        private final java.util.LinkedHashMap<String, Sighting> entries = new java.util.LinkedHashMap<>();

        private static String key(byte[] aliasBytes) {
            StringBuilder hex = new StringBuilder();
            for (byte b : aliasBytes) hex.append(String.format("%02x", b & 0xff));
            return hex.toString();
        }

        private void prune(long nowMs) {
            java.util.Iterator<java.util.Map.Entry<String, Sighting>> it = entries.entrySet().iterator();
            while (it.hasNext()) {
                if (nowMs - it.next().getValue().seenAtMs > TTL_MS) it.remove();
            }
        }

        synchronized void insert(byte[] aliasBytes, int rssi, long nowMs) {
            if (aliasBytes == null || aliasBytes.length != 8) return;
            prune(nowMs);
            String key = key(aliasBytes);
            entries.remove(key);
            entries.put(key, new Sighting(aliasBytes.clone(), rssi, nowMs));
            while (entries.size() > MAX_ENTRIES) {
                String first = entries.keySet().iterator().next();
                entries.remove(first);
            }
        }

        synchronized ArrayList<Sighting> snapshot(long nowMs) {
            prune(nowMs);
            ArrayList<Sighting> out = new ArrayList<>();
            for (Sighting sighting : entries.values()) out.add(sighting);
            return out;
        }

        synchronized void clear() {
            entries.clear();
        }
    }

    static final class ScheduleStep {
        final boolean exhausted;
        final int dueIndex;
        final long nextAtMs;
        final long dueWindowEndMs;

        ScheduleStep(boolean exhausted, int dueIndex, long nextAtMs, long dueWindowEndMs) {
            this.exhausted = exhausted;
            this.dueIndex = dueIndex;
            this.nextAtMs = nextAtMs;
            this.dueWindowEndMs = dueWindowEndMs;
        }
    }

    static ScheduleStep selectNextScheduleStep(long nowMs, List<AliasRotation> schedule, long windowDurationMs) {
        if (schedule == null || schedule.isEmpty()) return new ScheduleStep(false, -1, 0, 0);
        AliasRotation last = schedule.get(schedule.size() - 1);
        long exhaustionAtMs = last.startAtMs + windowDurationMs;
        if (nowMs >= exhaustionAtMs) return new ScheduleStep(true, -1, 0, 0);

        int dueIndex = -1;
        long dueWindowEndMs = 0;
        for (int i = 0; i < schedule.size(); i++) {
            AliasRotation rotation = schedule.get(i);
            if (rotation.startAtMs <= nowMs && rotation.startAtMs + windowDurationMs > nowMs) {
                dueIndex = i;
                dueWindowEndMs = rotation.startAtMs + windowDurationMs;
            }
        }

        long nextAtMs = exhaustionAtMs;
        for (AliasRotation rotation : schedule) {
            if (rotation.startAtMs > nowMs) nextAtMs = Math.min(nextAtMs, rotation.startAtMs);
        }
        return new ScheduleStep(false, dueIndex, nextAtMs, dueWindowEndMs);
    }

    private List<AliasRotation> decodeAliasSchedule(PluginCall call) throws IllegalArgumentException {
        ArrayList<AliasRotation> out = new ArrayList<>();
        JSArray encoded = call.getArray("aliasSchedule");
        if (encoded == null) return out;
        try {
            for (int i = 0; i < encoded.length(); i++) {
                org.json.JSONObject entry = encoded.getJSONObject(i);
                long startAtMs = entry.getLong("startAtMs");
                String aliasB64 = entry.getString("aliasB64");
                byte[] alias = Base64.decode(aliasB64, Base64.DEFAULT);
                if (alias.length != 8) throw new IllegalArgumentException("aliasSchedule entries must decode to exactly 8 bytes");
                out.add(new AliasRotation(startAtMs, alias));
            }
        } catch (org.json.JSONException e) {
            throw new IllegalArgumentException("aliasSchedule entries require startAtMs and aliasB64");
        }
        out.sort((a, b) -> Long.compare(a.startAtMs, b.startAtMs));
        return out;
    }

    static long decodeWindowDurationValue(Object raw) throws IllegalArgumentException {
        if (raw == null || raw == org.json.JSONObject.NULL) return DEFAULT_WINDOW_DURATION_MS;
        if (!(raw instanceof Number)) {
            throw new IllegalArgumentException("windowDurationMs must be a number");
        }
        double d = ((Number) raw).doubleValue();
        if (!Double.isFinite(d) || d <= 0 || Math.floor(d) != d) {
            throw new IllegalArgumentException("windowDurationMs must be a positive integer");
        }
        return ((Number) raw).longValue();
    }

    private long decodeWindowDuration(PluginCall call) throws IllegalArgumentException {
        JSObject data = call.getData();
        return decodeWindowDurationValue(data == null ? null : data.opt("windowDurationMs"));
    }

    private void doStartHosting(PluginCall call) {
        byte[] payload;
        byte[] aliasBytes;
        List<AliasRotation> aliasSchedule;
        long windowDurationMs;
        try {
            payload = Base64.decode(call.getString("payloadB64", ""), Base64.DEFAULT);
            aliasBytes = decodeAlias(call);
            aliasSchedule = decodeAliasSchedule(call);
            windowDurationMs = decodeWindowDuration(call);
        } catch (IllegalArgumentException e) {
            call.reject("payloadB64/aliasB64/aliasSchedule/windowDurationMs is invalid: " + e.getMessage());
            return;
        }
        synchronized (hostingLock) {
            hostedPayload = payload;
            hostedChunks = null;
            outboxChunkPositions.clear();
        }
        startHostingTransport(call, payload.length, aliasBytes, aliasSchedule, windowDurationMs);
    }

    private void doStartHostingChunks(PluginCall call) {
        JSArray encoded = call.getArray("payloadsB64");
        if (encoded == null || encoded.length() == 0) {
            call.reject("payloadsB64 must be a non-empty array");
            return;
        }
        ArrayList<byte[]> chunks = new ArrayList<>();
        int total = 0;
        byte[] aliasBytes;
        List<AliasRotation> aliasSchedule;
        long windowDurationMs;
        try {
            aliasBytes = decodeAlias(call);
            aliasSchedule = decodeAliasSchedule(call);
            windowDurationMs = decodeWindowDuration(call);
        } catch (IllegalArgumentException e) {
            call.reject("aliasB64/aliasSchedule/windowDurationMs is invalid: " + e.getMessage());
            return;
        }
        try {
            for (int i = 0; i < encoded.length(); i++) {
                byte[] chunk = Base64.decode(encoded.getString(i), Base64.DEFAULT);
                if (chunk.length == 0 || chunk.length > 512) {
                    call.reject("each hosted chunk must be 1..512 bytes");
                    return;
                }
                chunks.add(chunk);
                total += chunk.length;
            }
        } catch (Exception e) {
            call.reject("payloadsB64 contains invalid base64");
            return;
        }
        synchronized (hostingLock) {
            hostedPayload = new byte[0];
            hostedChunks = chunks;
            outboxChunkPositions.clear();
        }
        startHostingTransport(call, total, aliasBytes, aliasSchedule, windowDurationMs);
    }

    private PendingIntent rotationPendingIntent(long generation) {
        Intent intent = new Intent(getContext(), SvrntyBleForegroundService.class);
        intent.setAction(SvrntyBleForegroundService.ACTION_ROTATE_TICK);
        intent.putExtra(SvrntyBleForegroundService.EXTRA_GENERATION, generation);
        return PendingIntent.getService(
            getContext(),
            4702,
            intent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );
    }

    private void cancelRotationAlarmLocked() {
        AlarmManager alarmManager = (AlarmManager) getContext().getSystemService(Context.ALARM_SERVICE);
        if (alarmManager != null) alarmManager.cancel(rotationPendingIntent(hostGeneration));
    }

    private void scheduleRotationAlarmLocked(long generation, long wallClockAtMs) {
        if (wallClockAtMs <= 0) return;
        AlarmManager alarmManager = (AlarmManager) getContext().getSystemService(Context.ALARM_SERVICE);
        if (alarmManager == null) return;
        long delayMs = Math.max(0L, wallClockAtMs - System.currentTimeMillis());
        alarmManager.setAndAllowWhileIdle(
            AlarmManager.ELAPSED_REALTIME_WAKEUP,
            SystemClock.elapsedRealtime() + delayMs,
            rotationPendingIntent(generation)
        );
    }

    private AdvertiseData scanResponseForAlias(byte[] aliasBytes) {
        if (aliasBytes == null) return null;
        return new AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .addServiceData(new ParcelUuid(SERVICE_UUID), aliasBytes)
            .build();
    }

    private int hardwareDurationUnits(long windowEndMs) {
        long remainingMs = Math.max(1L, windowEndMs - System.currentTimeMillis());
        long units = (remainingMs + 9L) / 10L;
        return (int) Math.max(1L, Math.min(65535L, units));
    }

    private void stopAdvertisingSetLocked() {
        AdvertisingSetCallback callback = activeSetCallback;
        activeSetCallback = null;
        advertising = false;
        if (advertiser != null && callback != null) {
            try {
                advertiser.stopAdvertisingSet(callback);
            } catch (RuntimeException ignored) {}
        }
    }

    private void startAdvertisingLocked(byte[] aliasBytes, long windowEndMs) {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) {
            throw new UnsupportedOperationException("hardware advertising-set timeout requires Android 8.0 (API 26)");
        }
        stopAdvertisingSetLocked();
        AdvertiseData scanResponse = scanResponseForAlias(aliasBytes);
        AdvertisingSetParameters parameters = new AdvertisingSetParameters.Builder()
            .setLegacyMode(true)
            .setConnectable(true)
            .setScannable(true)
            .setInterval(AdvertisingSetParameters.INTERVAL_MEDIUM)
            .setTxPowerLevel(AdvertisingSetParameters.TX_POWER_MEDIUM)
            .build();
        AdvertisingSetCallback callback = new AdvertisingSetCallback() {
            @Override
            public void onAdvertisingSetStarted(AdvertisingSet advertisingSet, int txPower, int status) {
                synchronized (hostingLock) {
                    if (activeSetCallback != this) return;
                    if (status == AdvertisingSetCallback.ADVERTISE_SUCCESS && hostActive) {
                        advertising = true;
                    } else {
                        advertising = false;
                        Log.w(TAG, "advertising set start failed: " + status);
                    }
                }
            }

            @Override
            public void onAdvertisingSetStopped(AdvertisingSet advertisingSet) {
                synchronized (hostingLock) {
                    if (activeSetCallback == this) {
                        advertising = false;
                        activeSetCallback = null;
                    }
                }
            }
        };
        activeSetCallback = callback;
        currentWindowEndMs = windowEndMs;
        advertiser.startAdvertisingSet(
            parameters,
            activeAdvertiseData,
            scanResponse,
            null,
            null,
            hardwareDurationUnits(windowEndMs),
            0,
            callback
        );
    }

    private long initialWindowEndMs(long now, List<AliasRotation> aliasSchedule, long windowDurationMs) {
        long windowStart = (now / windowDurationMs) * windowDurationMs;
        for (AliasRotation rotation : aliasSchedule) {
            if (rotation.startAtMs <= now) windowStart = rotation.startAtMs;
        }
        return windowStart + windowDurationMs;
    }

    private void onScheduleExhausted(long generation) {
        synchronized (hostingLock) {
            if (generation != hostGeneration || !hostActive) return;
            stopAdvertisingSetLocked();
            hostActive = false;
            exhausted = true;
            hostedPayload = new byte[0];
            hostedChunks = null;
            outboxChunkPositions.clear();
            currentAliasBytes = null;
            currentWindowEndMs = 0;
            activeAdvertiseData = null;
            activeAliasSchedule = new ArrayList<>();
            activeScheduleIndex = -1;
            cancelRotationAlarmLocked();
        }
        syncForegroundServiceState();
    }

    private void handleRotationTick(long generation) {
        long nextAtMs = 0;
        boolean shouldExhaust = false;
        synchronized (hostingLock) {
            if (generation != hostGeneration || !hostActive) return;
            long now = System.currentTimeMillis();
            ScheduleStep step = selectNextScheduleStep(now, activeAliasSchedule, activeWindowDurationMs);
            if (step.exhausted) {
                shouldExhaust = true;
            } else {
                if (step.dueIndex >= 0 && step.dueIndex != activeScheduleIndex) {
                    AliasRotation due = activeAliasSchedule.get(step.dueIndex);
                    try {
                        currentAliasBytes = due.aliasBytes.clone();
                        startAdvertisingLocked(currentAliasBytes, step.dueWindowEndMs);
                        activeScheduleIndex = step.dueIndex;
                        rotationCount += 1;
                    } catch (RuntimeException e) {
                        Log.w(TAG, "alias rotation failed: " + e.getMessage());
                    }
                }
                nextAtMs = step.nextAtMs;
            }
        }
        if (shouldExhaust) {
            onScheduleExhausted(generation);
            return;
        }
        synchronized (hostingLock) {
            if (generation == hostGeneration && hostActive) scheduleRotationAlarmLocked(generation, nextAtMs);
        }
    }

    private boolean startHostingService() {
        try {
            ContextCompat.startForegroundService(
                getContext(),
                new Intent(getContext(), SvrntyBleForegroundService.class)
            );
            foregroundServiceWanted = true;
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "could not start local radio foreground service: " + e.getMessage());
            return false;
        }
    }

    private void stopHostingService() {
        foregroundServiceWanted = false;
        try {
            getContext().stopService(new Intent(getContext(), SvrntyBleForegroundService.class));
        } catch (RuntimeException ignored) {}
    }

    private void syncForegroundServiceState() {
        boolean wanted;
        synchronized (hostingLock) {
            wanted = hostActive || passiveScanActive;
        }
        if (wanted == foregroundServiceWanted) return;
        if (wanted) {
            startHostingService();
        } else {
            stopHostingService();
        }
    }

    private void startHostingTransport(
        PluginCall call,
        int hostedBytes,
        byte[] aliasBytes,
        List<AliasRotation> aliasSchedule,
        long windowDurationMs
    ) {
        BluetoothManager bm = (BluetoothManager) getContext().getSystemService(Context.BLUETOOTH_SERVICE);
        if (bm == null || bm.getAdapter() == null || !bm.getAdapter().isEnabled()) {
            call.reject("bluetooth unavailable or off");
            return;
        }
        BluetoothAdapter adapter = bm.getAdapter();
        BluetoothLeAdvertiser nextAdvertiser = adapter.getBluetoothLeAdvertiser();
        if (nextAdvertiser == null) {
            call.reject("device does not support BLE advertising");
            return;
        }

        if (gattServer == null) {
            BluetoothGattCharacteristic outbox = new BluetoothGattCharacteristic(
                CHAR_OUTBOX_UUID,
                BluetoothGattCharacteristic.PROPERTY_READ,
                BluetoothGattCharacteristic.PERMISSION_READ);
            BluetoothGattCharacteristic inbox = new BluetoothGattCharacteristic(
                CHAR_INBOX_UUID,
                BluetoothGattCharacteristic.PROPERTY_WRITE | BluetoothGattCharacteristic.PROPERTY_WRITE_NO_RESPONSE,
                BluetoothGattCharacteristic.PERMISSION_WRITE);

            BluetoothGattService service = new BluetoothGattService(
                SERVICE_UUID, BluetoothGattService.SERVICE_TYPE_PRIMARY);
            service.addCharacteristic(outbox);
            service.addCharacteristic(inbox);

            gattServer = bm.openGattServer(getContext(), serverCallback);
            if (gattServer == null || !gattServer.addService(service)) {
                call.reject("failed to start GATT server");
                return;
            }
        }

        synchronized (hostingLock) {
            advertiser = nextAdvertiser;
            hostGeneration += 1;
            final long generation = hostGeneration;
            cancelRotationAlarmLocked();
            hostActive = true;
            exhausted = false;
            rotationCount = 0;

            activeAdvertiseData = new AdvertiseData.Builder()
                .addServiceUuid(new ParcelUuid(SERVICE_UUID))
                .setIncludeDeviceName(false)
                .build();

            long now = System.currentTimeMillis();
            activeAliasSchedule = new ArrayList<>(aliasSchedule);
            activeWindowDurationMs = windowDurationMs;
            activeScheduleIndex = -1;
            ScheduleStep initialStep = selectNextScheduleStep(now, activeAliasSchedule, activeWindowDurationMs);
            byte[] initialAlias = aliasBytes;
            long initialWindowEndMs = initialWindowEndMs(now, aliasSchedule, windowDurationMs);
            if (initialStep.dueIndex >= 0) {
                AliasRotation due = activeAliasSchedule.get(initialStep.dueIndex);
                initialAlias = due.aliasBytes;
                initialWindowEndMs = initialStep.dueWindowEndMs;
                activeScheduleIndex = initialStep.dueIndex;
            }
            currentAliasBytes = initialAlias == null ? null : initialAlias.clone();

            try {
                startAdvertisingLocked(currentAliasBytes, initialWindowEndMs);
            } catch (RuntimeException e) {
                hostActive = false;
                call.reject("advertise permission denied or advertising-set unsupported", e);
                return;
            }

            scheduleRotationAlarmLocked(generation, initialStep.nextAtMs);
        }

        if (!startHostingService()) {
            stopHostingTransport();
            call.reject("local radio foreground service could not start");
            return;
        }
        call.resolve(new JSObject().put("hosting", true).put("bytes", hostedBytes));
    }

    private void stopHostingTransport() {
        synchronized (hostingLock) {
            hostGeneration += 1;
            cancelRotationAlarmLocked();
            hostActive = false;
            stopAdvertisingSetLocked();
            hostedPayload = new byte[0];
            hostedChunks = null;
            outboxChunkPositions.clear();
            currentAliasBytes = null;
            currentWindowEndMs = 0;
            activeAdvertiseData = null;
            activeAliasSchedule = new ArrayList<>();
            activeScheduleIndex = -1;
        }
        syncForegroundServiceState();
    }

    @Override
    protected void handleOnDestroy() {
        pluginInstances.remove(this);
        stopPassiveScanInternal(false);
        stopHostingTransport();
    }

    @PluginMethod
    public void stopHosting(PluginCall call) {
        stopHostingTransport();
        call.resolve();
    }

    private boolean missingBleScanPermission() {
        return Build.VERSION.SDK_INT >= Build.VERSION_CODES.S
            && getContext().checkSelfPermission(Manifest.permission.BLUETOOTH_SCAN)
                != PackageManager.PERMISSION_GRANTED;
    }

    private boolean requestPassiveScanPermissionsIfNeeded(PluginCall call, String callbackName) {
        boolean needsScan = missingBleScanPermission();
        boolean needsNotifications = missingNotificationPermission();
        if (!needsScan && !needsNotifications) return false;
        if (needsScan && needsNotifications) {
            requestPermissionForAliases(new String[] {"scan", "notifications"}, call, callbackName);
        } else {
            requestPermissionForAlias(needsScan ? "scan" : "notifications", call, callbackName);
        }
        call.setKeepAlive(true);
        return true;
    }

    @PluginMethod
    public void startPassiveScan(PluginCall call) {
        if (requestPassiveScanPermissionsIfNeeded(call, "startPassiveScanPermitted")) return;
        doStartPassiveScan(call);
    }

    @PermissionCallback
    private void startPassiveScanPermitted(PluginCall call) {
        if (missingBleScanPermission()) {
            call.reject("nearby devices permission is required for passive BLE scan");
            return;
        }
        if (missingNotificationPermission()) {
            call.reject("notification permission is required for the local radio Stop control");
            return;
        }
        doStartPassiveScan(call);
    }

    private void doStartPassiveScan(PluginCall call) {
        BluetoothManager bm = (BluetoothManager) getContext().getSystemService(Context.BLUETOOTH_SERVICE);
        BluetoothAdapter adapter = bm == null ? null : bm.getAdapter();
        if (adapter == null || !adapter.isEnabled()) {
            call.reject("bluetooth unavailable or off");
            return;
        }
        BluetoothLeScanner scanner = adapter.getBluetoothLeScanner();
        if (scanner == null) {
            call.reject("BLE scanner unavailable");
            return;
        }
        synchronized (hostingLock) {
            if (passiveScanActive) {
                call.resolve(new JSObject().put("scanning", true));
                return;
            }
            passiveScanner = scanner;
            passiveScanCallback = new ScanCallback() {
                @Override
                public void onScanResult(int callbackType, ScanResult result) {
                    if (result == null || result.getScanRecord() == null) return;
                    byte[] alias = result.getScanRecord().getServiceData(new ParcelUuid(SERVICE_UUID));
                    if (alias == null || alias.length != 8) return;
                    long seenAtMs = System.currentTimeMillis();
                    sightingStore.insert(alias, result.getRssi(), seenAtMs);
                    notifyListeners(
                        "peerSighted",
                        new JSObject()
                            .put("aliasB64", Base64.encodeToString(alias, Base64.NO_WRAP))
                            .put("rssi", result.getRssi())
                            .put("seenAtMs", seenAtMs)
                    );
                }

                @Override
                public void onScanFailed(int errorCode) {
                    Log.w(TAG, "passive scan failed: " + errorCode);
                    stopPassiveScanInternal(true);
                }
            };
            ScanFilter filter = new ScanFilter.Builder()
                .setServiceUuid(new ParcelUuid(SERVICE_UUID))
                .build();
            ScanSettings settings = new ScanSettings.Builder()
                .setScanMode(ScanSettings.SCAN_MODE_LOW_POWER)
                .build();
            try {
                scanner.startScan(java.util.Collections.singletonList(filter), settings, passiveScanCallback);
                passiveScanActive = true;
            } catch (RuntimeException e) {
                passiveScanCallback = null;
                passiveScanner = null;
                passiveScanActive = false;
                call.reject("passive BLE scan could not start", e);
                return;
            }
        }
        syncForegroundServiceState();
        call.resolve(new JSObject().put("scanning", true));
    }

    private void stopPassiveScanInternal(boolean syncService) {
        BluetoothLeScanner scanner;
        ScanCallback callback;
        synchronized (hostingLock) {
            scanner = passiveScanner;
            callback = passiveScanCallback;
            passiveScanner = null;
            passiveScanCallback = null;
            passiveScanActive = false;
        }
        if (scanner != null && callback != null) {
            try {
                scanner.stopScan(callback);
            } catch (RuntimeException ignored) {}
        }
        if (syncService) syncForegroundServiceState();
    }

    @PluginMethod
    public void stopPassiveScan(PluginCall call) {
        stopPassiveScanInternal(true);
        call.resolve(new JSObject().put("scanning", false));
    }

    @PluginMethod
    public void getPassiveSightings(PluginCall call) {
        JSArray sightings = new JSArray();
        long now = System.currentTimeMillis();
        for (Sighting sighting : sightingStore.snapshot(now)) {
            sightings.put(new JSObject()
                .put("aliasB64", Base64.encodeToString(sighting.aliasBytes, Base64.NO_WRAP))
                .put("rssi", sighting.rssi)
                .put("seenAtMs", sighting.seenAtMs));
        }
        JSObject out = new JSObject();
        synchronized (hostingLock) {
            out.put("scanning", passiveScanActive);
        }
        out.put("sightings", sightings);
        call.resolve(out);
    }

    @PluginMethod
    public void getAdapterState(PluginCall call) {
        JSObject out = new JSObject();
        BluetoothAdapter adapter = null;
        boolean supported = false;
        boolean enabled = false;
        boolean advertisingSupported = false;
        try {
            BluetoothManager bm = (BluetoothManager) getContext().getSystemService(Context.BLUETOOTH_SERVICE);
            adapter = bm == null ? null : bm.getAdapter();
            supported = adapter != null;
            enabled = adapter != null && adapter.isEnabled();
            advertisingSupported = enabled && adapter.getBluetoothLeAdvertiser() != null;
        } catch (RuntimeException ignored) {
            supported = false;
            enabled = false;
            advertisingSupported = false;
        }
        boolean hostingNow;
        synchronized (hostingLock) {
            hostingNow = hostActive;
        }
        out.put("supported", supported);
        out.put("enabled", enabled);
        out.put("advertisingSupported", advertisingSupported);
        out.put("hosting", hostingNow);
        out.put("serviceRunning", SvrntyBleForegroundService.isRunning());
        out.put("pendingInboxCount", inboxQueue.size());
        synchronized (hostingLock) {
            out.put("passiveScanning", passiveScanActive);
        }
        call.resolve(out);
    }

    @PluginMethod
    public void getHostingStatus(PluginCall call) {
        JSObject out = new JSObject();
        synchronized (hostingLock) {
            int scheduledRemaining = 0;
            long now = System.currentTimeMillis();
            if (hostActive) {
                for (AliasRotation rotation : activeAliasSchedule) {
                    if (rotation.startAtMs > now) scheduledRemaining += 1;
                }
            }
            out.put("hosting", hostActive);
            out.put("advertising", advertising);
            out.put("serviceRunning", SvrntyBleForegroundService.isRunning());
            out.put("exhausted", exhausted);
            if (currentAliasBytes != null) {
                StringBuilder hex = new StringBuilder();
                for (byte b : currentAliasBytes) hex.append(String.format("%02x", b & 0xff));
                out.put("currentAliasHex", hex.toString());
            }
            if (currentWindowEndMs > 0) out.put("currentWindowEndMs", currentWindowEndMs);
            if (lastNotificationStopAtMs > 0) out.put("lastNotificationStopAtMs", lastNotificationStopAtMs);
            out.put("rotationCount", rotationCount);
            out.put("scheduledRemaining", scheduledRemaining);
            out.put("pendingInboxCount", inboxQueue.size());
            out.put("passiveScanning", passiveScanActive);
        }
        call.resolve(out);
    }

    private void updateInboxNotification() {
        if (!SvrntyBleForegroundService.isRunning()) return;
        Intent intent = new Intent(getContext(), SvrntyBleForegroundService.class);
        intent.setAction(SvrntyBleForegroundService.ACTION_UPDATE_INBOX_COUNT);
        intent.putExtra(SvrntyBleForegroundService.EXTRA_INBOX_COUNT, inboxQueue.size());
        try {
            getContext().startService(intent);
        } catch (RuntimeException ignored) {}
    }

    private JSObject envelopeJson(ReceivedEnvelope envelope) {
        return new JSObject()
            .put("payloadB64", Base64.encodeToString(envelope.payload, Base64.NO_WRAP))
            .put("fromDevice", envelope.fromDevice)
            .put("receivedAtMs", envelope.receivedAtMs);
    }

    @PluginMethod
    public void drainInbox(PluginCall call) {
        // Backward-compatible single-envelope drain used by the original TS bridge.
        ReceivedEnvelope envelope = inboxQueue.poll();
        JSObject out = new JSObject();
        out.put("pending", envelope != null);
        if (envelope != null) {
            out.put("payloadB64", Base64.encodeToString(envelope.payload, Base64.NO_WRAP));
            out.put("fromDevice", envelope.fromDevice);
            out.put("receivedAtMs", envelope.receivedAtMs);
        }
        call.resolve(out);
        updateInboxNotification();
    }

    @PluginMethod
    public void takePendingEnvelope(PluginCall call) {
        ReceivedEnvelope envelope = inboxQueue.poll();
        JSObject out = new JSObject();
        if (envelope == null) {
            out.put("payloadB64", org.json.JSONObject.NULL);
            out.put("remaining", 0);
        } else {
            out.put("payloadB64", Base64.encodeToString(envelope.payload, Base64.NO_WRAP));
            out.put("fromDevice", envelope.fromDevice);
            out.put("receivedAtMs", envelope.receivedAtMs);
            out.put("remaining", inboxQueue.size());
        }
        call.resolve(out);
        updateInboxNotification();
    }

    @PluginMethod
    public void drainPendingEnvelopes(PluginCall call) {
        ArrayList<ReceivedEnvelope> drained = inboxQueue.drain();
        JSArray envelopes = new JSArray();
        for (ReceivedEnvelope envelope : drained) envelopes.put(envelopeJson(envelope));
        JSObject out = new JSObject();
        out.put("envelopes", envelopes);
        out.put("droppedCount", inboxQueue.droppedCount());
        call.resolve(out);
        updateInboxNotification();
    }

    private final BluetoothGattServerCallback serverCallback = new BluetoothGattServerCallback() {
        @Override
        public void onCharacteristicReadRequest(BluetoothDevice device, int requestId, int offset,
                                                BluetoothGattCharacteristic characteristic) {
            try {
                byte[] value;
                int chunkIndex = -1;
                int chunkCount = 0;
                String key = device.getAddress();
                synchronized (hostingLock) {
                    if (hostedChunks != null) {
                        chunkCount = hostedChunks.size();
                        Integer pos = outboxChunkPositions.get(key);
                        chunkIndex = pos == null || pos >= chunkCount ? 0 : pos;
                        value = hostedChunks.get(chunkIndex);
                    } else {
                        value = hostedPayload;
                    }
                }
                if (offset >= value.length) {
                    gattServer.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, new byte[0]);
                    return;
                }
                int len = Math.min(value.length - offset, 512);
                byte[] slice = new byte[len];
                System.arraycopy(value, offset, slice, 0, len);
                boolean sent = gattServer.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, slice);
                if (sent && chunkIndex >= 0 && offset + len >= value.length) {
                    synchronized (hostingLock) {
                        outboxChunkPositions.put(key, chunkIndex + 1 >= chunkCount ? 0 : chunkIndex + 1);
                    }
                }
            } catch (SecurityException e) {
                Log.w(TAG, "read response denied: " + e.getMessage());
            }
        }

        @Override
        public void onCharacteristicWriteRequest(BluetoothDevice device, int requestId,
                                                 BluetoothGattCharacteristic characteristic,
                                                 boolean preparedWrite, boolean responseNeeded,
                                                 int offset, byte[] value) {
            String key = device.getAddress();
            try {
                ByteArrayOutputStream buf = inboxBuffers.computeIfAbsent(key, k -> new ByteArrayOutputStream());
                if (offset == 0 && buf.size() == 0 && value.length >= 4) {
                    int total = ((value[0] & 0xff) << 24) | ((value[1] & 0xff) << 16)
                              | ((value[2] & 0xff) << 8) | (value[3] & 0xff);
                    if (total < 0 || total > InboxQueue.MAX_PAYLOAD_BYTES) {
                        buf.reset();
                        inboxExpected.remove(key);
                        inboxQueue.reject();
                        if (responseNeeded) {
                            gattServer.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value);
                        }
                        return;
                    }
                    inboxExpected.put(key, total + 4);
                }
                if (buf.size() + value.length > InboxQueue.MAX_PAYLOAD_BYTES + 4) {
                    buf.reset();
                    inboxExpected.remove(key);
                    inboxQueue.reject();
                    if (responseNeeded) {
                        gattServer.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value);
                    }
                    return;
                }
                buf.write(value, 0, value.length);
                if (responseNeeded) {
                    gattServer.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value);
                }
                Integer expected = inboxExpected.get(key);
                if (expected != null && buf.size() >= expected) {
                    byte[] full = buf.toByteArray();
                    byte[] payload = java.util.Arrays.copyOfRange(full, 4, full.length);
                    buf.reset();
                    inboxExpected.remove(key);
                    inboxQueue.enqueue(payload, key, System.currentTimeMillis());
                    notifyListeners("envelopeReceived",
                        new JSObject().put("bytes", payload.length).put("fromDevice", key));
                    updateInboxNotification();
                }
            } catch (SecurityException e) {
                Log.w(TAG, "write response denied: " + e.getMessage());
            }
        }
    };
}
