package dev.logfork.probe;

import android.Manifest;
import android.app.Activity;
import android.location.Location;
import android.location.LocationManager;
import android.os.Bundle;
import android.os.Handler;
import android.os.Looper;
import android.os.Process;
import android.os.SystemClock;
import android.os.storage.StorageManager;
import android.util.Log;
import android.widget.TextView;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.util.UUID;

/**
 * One run of a scenario, chosen by the "mode" extra:
 *   perm   read the location (fails when the permission is revoked)
 *   store  save an 8 MB cache file; with "full"=true it asks for more than
 *          the system can allocate, so the system refuses (nothing is written)
 *   anr    with "hang"=true the main thread sleeps 15 s; a tap during that
 *          time makes the system report an ANR
 * Logs never contain coordinates or other personal data.
 */
public class Main extends Activity {
    static final String T = "LfProbe";
    final Handler main = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView v = new TextView(this);
        v.setText("LogFork probe");
        v.setTextSize(32);
        v.setOnClickListener(x -> Log.i(T, "tap handled at uptime " + SystemClock.uptimeMillis()));
        setContentView(v);
        String mode = getIntent().getStringExtra("mode");
        Log.i(T, "start mode=" + mode + " pid=" + Process.myPid());
        for (int i = 0; i < 20; i++) {
            Log.d(T, "warmup step " + i + " took " + (3 + i * 37 % 11) + "ms");
        }
        if ("perm".equals(mode)) {
            perm();
        } else if ("store".equals(mode)) {
            store(getIntent().getBooleanExtra("full", false));
        } else if ("anr".equals(mode)) {
            boolean hang = getIntent().getBooleanExtra("hang", false);
            main.postDelayed(() -> work(hang), 800);
        }
        main.postDelayed(() -> Log.i(T, "done mode=" + mode), 9000);
    }

    void perm() {
        int r = checkSelfPermission(Manifest.permission.ACCESS_FINE_LOCATION);
        Log.i(T, "location permission check result=" + r);
        LocationManager lm = getSystemService(LocationManager.class);
        try {
            Location l = lm.getLastKnownLocation(LocationManager.NETWORK_PROVIDER);
            Log.i(T, "last known location " + (l == null ? "none" : "available"));
            lm.getCurrentLocation(LocationManager.NETWORK_PROVIDER, null, getMainExecutor(),
                    loc -> Log.i(T, "current location " + (loc == null ? "none" : "received")));
            Log.i(T, "location request sent");
        } catch (SecurityException e) {
            Log.e(T, "location read failed", e);
        }
    }

    void store(boolean full) {
        StorageManager sm = getSystemService(StorageManager.class);
        File f = new File(getCacheDir(), "blob.bin");
        try {
            UUID u = sm.getUuidForPath(getCacheDir());
            long can = sm.getAllocatableBytes(u);
            long want = full ? can + (1L << 30) : 8L << 20;
            Log.i(T, "allocatable " + (can >> 20) + " MB, saving " + (want >> 20) + " MB");
            try (FileOutputStream o = new FileOutputStream(f)) {
                sm.allocateBytes(o.getFD(), want);
                o.write(new byte[1 << 20]);
            }
            Log.i(T, "cache file saved");
        } catch (IOException e) {
            Log.e(T, "cache file save failed", e);
        } finally {
            if (f.delete()) {
                Log.d(T, "cache file removed");
            }
        }
    }

    void work(boolean hang) {
        Log.i(T, "loading feed on main thread");
        if (hang) {
            SystemClock.sleep(15000);
        } else {
            SystemClock.sleep(50);
        }
        Log.i(T, "feed loaded");
    }
}
