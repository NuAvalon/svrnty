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
import android.bluetooth.le.AdvertiseCallback;
import android.bluetooth.le.AdvertiseData;
import android.bluetooth.le.AdvertiseSettings;
import android.bluetooth.le.BluetoothLeAdvertiser;
import android.content.Context;
import android.content.pm.PackageManager;
import android.os.ParcelUuid;
import android.util.Base64;
import android.util.Log;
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

/**
 * ANDROID-PORT: BLE peripheral leg of the local (relay-less) transport.
 *
 * The relay model is a dumb mailbox for opaque sealed blobs — this plugin
 * reproduces exactly that shape over BLE, nothing more:
 *
 *   READ characteristic  -> the host's outbox blob. Android central reads
 *                           cap at one 512-byte value, so larger frames are
 *                           hosted as a sequence of small blobs; each read
 *                           serves the next blob for that remote device.
 *   WRITE characteristic -> deposits INTO the host's inbox. Framing:
 *                           [u32be total_len][payload chunks]; completion
 *                           raises `envelopeReceived` with base64 payload.
 *
 * NO crypto happens here — bytes move, sealed, exactly as they would to a
 * relay. The sealed-envelope format is untouched; this is a byte pipe.
 *
 * Service/characteristic UUIDs are the app's own (see BleIds below) —
 * a device discovers svrnty peers by scanning for SERVICE_UUID in
 * advertisements.
 */
@CapacitorPlugin(
    name = "SvrntyBle",
    permissions = {
        @Permission(strings = {Manifest.permission.BLUETOOTH_ADVERTISE}, alias = "advertise"),
        @Permission(strings = {Manifest.permission.BLUETOOTH_CONNECT}, alias = "connect"),
    }
)
public class SvrntyBlePlugin extends Plugin {
    private static final String TAG = "SvrntyBle";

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

    /** Per-remote-device deposit assembly (framed writes). */
    private final Map<String, ByteArrayOutputStream> inboxBuffers = new HashMap<>();
    private final Map<String, Integer> inboxExpected = new HashMap<>();

    @PluginMethod
    public void startHosting(PluginCall call) {
        if (getContext().checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE)
                != PackageManager.PERMISSION_GRANTED) {
            requestAllPermissions(call, "startHostingPermitted");
            call.setKeepAlive(true);
            return;
        }
        doStartHosting(call);
    }

    @PermissionCallback
    private void startHostingPermitted(PluginCall call) {
        doStartHosting(call);
    }

    @PluginMethod
    public void startHostingChunks(PluginCall call) {
        if (getContext().checkSelfPermission(Manifest.permission.BLUETOOTH_ADVERTISE)
                != PackageManager.PERMISSION_GRANTED) {
            requestAllPermissions(call, "startHostingChunksPermitted");
            call.setKeepAlive(true);
            return;
        }
        doStartHostingChunks(call);
    }

    @PermissionCallback
    private void startHostingChunksPermitted(PluginCall call) {
        doStartHostingChunks(call);
    }

    private byte[] decodeAlias(PluginCall call) throws IllegalArgumentException {
        String encoded = call.getString("aliasB64");
        if (encoded == null || encoded.length() == 0) return null;
        byte[] alias = Base64.decode(encoded, Base64.DEFAULT);
        if (alias.length != 8) throw new IllegalArgumentException("alias must decode to exactly 8 bytes");
        return alias;
    }

    private void doStartHosting(PluginCall call) {
        byte[] payload;
        byte[] aliasBytes;
        try {
            payload = Base64.decode(call.getString("payloadB64", ""), Base64.DEFAULT);
            aliasBytes = decodeAlias(call);
        } catch (IllegalArgumentException e) {
            call.reject("payloadB64/aliasB64 is invalid: " + e.getMessage());
            return;
        }
        synchronized (hostingLock) {
            hostedPayload = payload;
            hostedChunks = null;
            outboxChunkPositions.clear();
        }
        startHostingTransport(call, payload.length, aliasBytes);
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
        try {
            aliasBytes = decodeAlias(call);
        } catch (IllegalArgumentException e) {
            call.reject("aliasB64 is invalid: " + e.getMessage());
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
        startHostingTransport(call, total, aliasBytes);
    }

    private void startHostingTransport(PluginCall call, int hostedBytes, byte[] aliasBytes) {
        BluetoothManager bm = (BluetoothManager) getContext().getSystemService(Context.BLUETOOTH_SERVICE);
        if (bm == null || bm.getAdapter() == null || !bm.getAdapter().isEnabled()) {
            call.reject("bluetooth unavailable or off");
            return;
        }
        BluetoothAdapter adapter = bm.getAdapter();
        advertiser = adapter.getBluetoothLeAdvertiser();
        if (advertiser == null) {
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

        AdvertiseSettings settings = new AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_BALANCED)
            .setConnectable(true)
            .setTimeout(0)
            .build();
        AdvertiseData data = new AdvertiseData.Builder()
            .addServiceUuid(new ParcelUuid(SERVICE_UUID))
            .setIncludeDeviceName(false)
            .build();

        AdvertiseData scanResponse = null;
        if (aliasBytes != null) {
            scanResponse = new AdvertiseData.Builder()
                .setIncludeDeviceName(false)
                .addServiceData(new ParcelUuid(SERVICE_UUID), aliasBytes)
                .build();
        }

        try {
            if (advertising) {
                advertiser.stopAdvertising(advertiseCallback);
                advertising = false;
            }
            if (scanResponse != null) {
                advertiser.startAdvertising(settings, data, scanResponse, advertiseCallback);
            } else {
                advertiser.startAdvertising(settings, data, advertiseCallback);
            }
        } catch (SecurityException e) {
            call.reject("advertise permission denied", e);
            return;
        }
        call.resolve(new JSObject().put("hosting", true).put("bytes", hostedBytes));
    }

    @PluginMethod
    public void stopHosting(PluginCall call) {
        try {
            if (advertiser != null) advertiser.stopAdvertising(advertiseCallback);
            advertising = false;
        } catch (SecurityException ignored) {}
        synchronized (hostingLock) {
            hostedPayload = new byte[0];
            hostedChunks = null;
            outboxChunkPositions.clear();
        }
        call.resolve();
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

    private final AdvertiseCallback advertiseCallback = new AdvertiseCallback() {
        @Override
        public void onStartSuccess(AdvertiseSettings settingsInEffect) {
            advertising = true;
        }

        @Override
        public void onStartFailure(int errorCode) {
            advertising = false;
            Log.w(TAG, "advertise failed: " + errorCode);
        }
    };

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
