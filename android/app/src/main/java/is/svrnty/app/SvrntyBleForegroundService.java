package is.svrnty.app;

import android.app.Notification;
import android.app.NotificationChannel;
import android.app.NotificationManager;
import android.app.PendingIntent;
import android.app.Service;
import android.content.Intent;
import android.content.pm.ServiceInfo;
import android.os.Build;
import android.os.IBinder;
import androidx.core.app.NotificationCompat;
import androidx.core.app.ServiceCompat;

/**
 * User-visible foreground service for the experimental local-radio BLE host.
 * It is started only by an explicit hosting action in /local and exposes an
 * always-available Stop action; it never auto-starts on boot or relaunch.
 */
public class SvrntyBleForegroundService extends Service {
    public static final String ACTION_STOP_HOSTING = "is.svrnty.app.action.STOP_LOCAL_RADIO_HOSTING";
    public static final String ACTION_ROTATE_TICK = "is.svrnty.app.action.BLE_ROTATE_TICK";
    public static final String ACTION_UPDATE_INBOX_COUNT = "is.svrnty.app.action.UPDATE_INBOX_COUNT";
    public static final String EXTRA_GENERATION = "generation";
    public static final String EXTRA_INBOX_COUNT = "inboxCount";
    private static final String CHANNEL_ID = "svrnty_local_radio";
    private static final int NOTIFICATION_ID = 4701;
    private static volatile boolean running = false;
    private static volatile int inboxCount = 0;

    public static boolean isRunning() {
        return running;
    }

    @Override
    public void onCreate() {
        super.onCreate();
        createChannel();
    }

    @Override
    public int onStartCommand(Intent intent, int flags, int startId) {
        if (intent != null && ACTION_STOP_HOSTING.equals(intent.getAction())) {
            SvrntyBlePlugin.stopHostingFromNotification();
            running = false;
            inboxCount = 0;
            stopForeground(STOP_FOREGROUND_REMOVE);
            stopSelf();
            return START_NOT_STICKY;
        }

        if (intent != null && ACTION_ROTATE_TICK.equals(intent.getAction())) {
            long generation = intent.getLongExtra(EXTRA_GENERATION, -1L);
            SvrntyBlePlugin.onRotationTickFromService(generation);
            return START_NOT_STICKY;
        }

        if (intent != null && ACTION_UPDATE_INBOX_COUNT.equals(intent.getAction())) {
            inboxCount = Math.max(0, intent.getIntExtra(EXTRA_INBOX_COUNT, 0));
            if (running) {
                startForeground(NOTIFICATION_ID, buildNotification());
            } else {
                stopSelf();
            }
            return START_NOT_STICKY;
        }

        Notification notification = buildNotification();
        try {
            ServiceCompat.startForeground(
                this,
                NOTIFICATION_ID,
                notification,
                ServiceInfo.FOREGROUND_SERVICE_TYPE_CONNECTED_DEVICE
            );
            running = true;
        } catch (RuntimeException e) {
            running = false;
            stopSelf();
        }
        return START_NOT_STICKY;
    }

    private void createChannel() {
        if (Build.VERSION.SDK_INT < Build.VERSION_CODES.O) return;
        NotificationChannel channel = new NotificationChannel(
            CHANNEL_ID,
            "SVRNTY Local Radio",
            NotificationManager.IMPORTANCE_LOW
        );
        channel.setDescription("Experimental BLE hosting and alias rotation");
        NotificationManager manager = getSystemService(NotificationManager.class);
        if (manager != null) manager.createNotificationChannel(channel);
    }

    private Notification buildNotification() {
        Intent stopIntent = new Intent(this, SvrntyBleForegroundService.class);
        stopIntent.setAction(ACTION_STOP_HOSTING);
        PendingIntent stopPendingIntent = PendingIntent.getService(
            this,
            1,
            stopIntent,
            PendingIntent.FLAG_UPDATE_CURRENT | PendingIntent.FLAG_IMMUTABLE
        );

        return new NotificationCompat.Builder(this, CHANNEL_ID)
            .setSmallIcon(android.R.drawable.stat_sys_data_bluetooth)
            .setContentTitle("SVRNTY Local Radio active")
            .setContentText(inboxCount > 0
                ? "SVRNTY Local Radio — " + inboxCount + " sealed message(s) waiting"
                : "Experimental BLE hosting & alias rotation")
            .setOngoing(true)
            .setCategory(NotificationCompat.CATEGORY_SERVICE)
            .addAction(0, "Stop", stopPendingIntent)
            .build();
    }

    @Override
    public void onDestroy() {
        running = false;
        inboxCount = 0;
        super.onDestroy();
    }

    @Override
    public IBinder onBind(Intent intent) {
        return null;
    }
}
