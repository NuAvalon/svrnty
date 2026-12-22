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
import android.content.Context;
import android.content.Intent;
import android.content.pm.PackageManager;
import android.os.Build;
import android.os.ParcelUuid;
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
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;
import java.util.concurrent.ScheduledExecutorService;
import java.util.concurrent.ScheduledFuture;
import java.util.concurrent.TimeUnit;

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
        @Permission(strings = {Manifest.permission.POST_NOTIFICATIONS}, alias = "notifications"),
    }
)
public class SvrntyBlePlugin extends Plugin {
    private static final String TAG = "SvrntyBle";
    private static final long DEFAULT_WINDOW_DURATION_MS = 300_000L;
    interface HostingStopCallback {
        void stopHostingFromNotification();
    }

    private static volatile HostingStopCallback hostingStopCallback = null;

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
    private ScheduledExecutorService rotationExecutor = null;
    private final List<ScheduledFuture<?>> rotationFutures = new ArrayList<>();
    private ScheduledFuture<?> exhaustionFuture = null;
    private volatile long lastNotificationStopAtMs = 0;

    /** Per-remote-device deposit assembly (framed writes). */
    private final Map<String, ByteArrayOutputStream> inboxBuffers = new HashMap<>();
    private final Map<String, Integer> inboxExpected = new HashMap<>();

    @Override
    public void load() {
        hostingStopCallback = this::handleNotificationStop;
    }

    static void stopHostingFromNotification() {
        HostingStopCallback callback = hostingStopCallback;
        if (callback != null) callback.stopHostingFromNotification();
    }

    private void handleNotificationStop() {
        lastNotificationStopAtMs = System.currentTimeMillis();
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

    private static final class AliasRotation {
        final long startAtMs;
        final byte[] aliasBytes;

        AliasRotation(long startAtMs, byte[] aliasBytes) {
            this.startAtMs = startAtMs;
            this.aliasBytes = aliasBytes;
        }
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

    private void cancelRotationFuturesLocked() {
        for (ScheduledFuture<?> future : rotationFutures) future.cancel(false);
        rotationFutures.clear();
        if (exhaustionFuture != null) exhaustionFuture.cancel(false);
        exhaustionFuture = null;
    }

    private ScheduledExecutorService rotationExecutorLocked() {
        if (rotationExecutor == null || rotationExecutor.isShutdown()) {
            rotationExecutor = Executors.newSingleThreadScheduledExecutor((runnable) -> {
                Thread thread = new Thread(runnable, "svrnty-ble-alias-rotation");
                thread.setDaemon(true);
                return thread;
            });
        }
        return rotationExecutor;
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

    private void rotateAlias(long generation, byte[] nextAliasBytes, long windowEndMs) {
        synchronized (hostingLock) {
            if (generation != hostGeneration || !hostActive || advertiser == null) return;
            try {
                currentAliasBytes = nextAliasBytes.clone();
                startAdvertisingLocked(currentAliasBytes, windowEndMs);
                rotationCount += 1;
            } catch (RuntimeException e) {
                Log.w(TAG, "alias rotation failed: " + e.getMessage());
            }
        }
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
            cancelRotationFuturesLocked();
        }
        stopHostingService();
    }

    private boolean startHostingService() {
        try {
            ContextCompat.startForegroundService(
                getContext(),
                new Intent(getContext(), SvrntyBleForegroundService.class)
            );
            return true;
        } catch (RuntimeException e) {
            Log.w(TAG, "could not start local radio foreground service: " + e.getMessage());
            return false;
        }
    }

    private void stopHostingService() {
        try {
            getContext().stopService(new Intent(getContext(), SvrntyBleForegroundService.class));
        } catch (RuntimeException ignored) {}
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
            cancelRotationFuturesLocked();
            hostActive = true;
            exhausted = false;
            rotationCount = 0;

            activeAdvertiseData = new AdvertiseData.Builder()
                .addServiceUuid(new ParcelUuid(SERVICE_UUID))
                .setIncludeDeviceName(false)
                .build();

            long now = System.currentTimeMillis();
            byte[] initialAlias = aliasBytes;
            for (AliasRotation rotation : aliasSchedule) {
                if (rotation.startAtMs <= now) initialAlias = rotation.aliasBytes;
            }
            currentAliasBytes = initialAlias == null ? null : initialAlias.clone();
            long initialWindowEndMs = initialWindowEndMs(now, aliasSchedule, windowDurationMs);

            try {
                startAdvertisingLocked(currentAliasBytes, initialWindowEndMs);
            } catch (RuntimeException e) {
                hostActive = false;
                call.reject("advertise permission denied or advertising-set unsupported", e);
                return;
            }

            for (AliasRotation rotation : aliasSchedule) {
                if (rotation.startAtMs <= now) continue;
                long delayMs = Math.max(0, rotation.startAtMs - System.currentTimeMillis());
                final byte[] rotatedAlias = rotation.aliasBytes.clone();
                final long rotationWindowEndMs = rotation.startAtMs + windowDurationMs;
                rotationFutures.add(rotationExecutorLocked().schedule(
                    () -> rotateAlias(generation, rotatedAlias, rotationWindowEndMs),
                    delayMs,
                    TimeUnit.MILLISECONDS
                ));
            }

            if (!aliasSchedule.isEmpty()) {
                AliasRotation last = aliasSchedule.get(aliasSchedule.size() - 1);
                long exhaustionAtMs = last.startAtMs + windowDurationMs;
                long exhaustionDelayMs = Math.max(0, exhaustionAtMs - System.currentTimeMillis());
                exhaustionFuture = rotationExecutorLocked().schedule(
                    () -> onScheduleExhausted(generation),
                    exhaustionDelayMs,
                    TimeUnit.MILLISECONDS
                );
            }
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
            cancelRotationFuturesLocked();
            hostActive = false;
            stopAdvertisingSetLocked();
            hostedPayload = new byte[0];
            hostedChunks = null;
            outboxChunkPositions.clear();
            currentAliasBytes = null;
            currentWindowEndMs = 0;
            activeAdvertiseData = null;
        }
        stopHostingService();
    }

    @Override
    protected void handleOnDestroy() {
        hostingStopCallback = null;
        stopHostingTransport();
        synchronized (hostingLock) {
            if (rotationExecutor != null) rotationExecutor.shutdownNow();
        }
    }

    @PluginMethod
    public void stopHosting(PluginCall call) {
        stopHostingTransport();
        call.resolve();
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
        call.resolve(out);
    }

    @PluginMethod
    public void getHostingStatus(PluginCall call) {
        JSObject out = new JSObject();
        synchronized (hostingLock) {
            int scheduledRemaining = 0;
            for (ScheduledFuture<?> future : rotationFutures) {
                if (!future.isDone() && !future.isCancelled()) scheduledRemaining += 1;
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
        }
        call.resolve(out);
    }

    @PluginMethod
    public void drainInbox(PluginCall call) {
        // JS polls pending deposits when it wants them — keeps the plugin
        // push-free for payloads (events carry only a size hint).
        JSObject out = new JSObject();
        out.put("pending", pendingPayload != null);
        if (pendingPayload != null) {
            out.put("payloadB64", Base64.encodeToString(pendingPayload, Base64.NO_WRAP));
            out.put("fromDevice", pendingFrom);
            pendingPayload = null;
            pendingFrom = null;
        }
        call.resolve(out);
    }

    private byte[] pendingPayload;
    private String pendingFrom;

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
                    inboxExpected.put(key, total + 4);
                }
                buf.write(value, 0, value.length);
                if (responseNeeded) {
                    gattServer.sendResponse(device, requestId, BluetoothGatt.GATT_SUCCESS, offset, value);
                }
                Integer expected = inboxExpected.get(key);
                if (expected != null && buf.size() >= expected) {
                    byte[] full = buf.toByteArray();
                    pendingPayload = java.util.Arrays.copyOfRange(full, 4, full.length);
                    pendingFrom = key;
                    buf.reset();
                    inboxExpected.remove(key);
                    notifyListeners("envelopeReceived",
                        new JSObject().put("bytes", pendingPayload.length).put("fromDevice", key));
                }
            } catch (SecurityException e) {
                Log.w(TAG, "write response denied: " + e.getMessage());
            }
        }
    };
}
