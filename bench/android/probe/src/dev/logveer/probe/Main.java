package dev.logveer.probe;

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
import java.io.BufferedReader;
import java.io.File;
import java.io.FileOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.InputStreamReader;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.ArrayList;
import java.util.List;
import java.util.UUID;

/**
 * One run of a scenario, chosen by the "mode" extra:
 *   perm   read the location (fails when the permission is revoked)
 *   store  save an 8 MB cache file; with "full"=true it asks for more than
 *          the system can allocate, so the system refuses (nothing is written)
 *   anr    with "hang"=true the main thread sleeps 15 s; a tap during that
 *          time makes the system report an ANR
 *   http   load 5 feed pages from the local test server (bench/android/lf_server.py,
 *          reached through `adb reverse`), which answers 200 or 503
 *   mem    fill an in-memory cache with 8 MB blocks: 4 blocks normally, with
 *          "oom"=true until the app's own Java heap runs out (it crashes with
 *          OutOfMemoryError; other apps are not affected)
 *   flow   one scripted app session (init, config/profile/feed requests to the
 *          local server, token refresh, cache warm-up, render and upload stats);
 *          "scenario" names a silent fault and "fault"=true injects it (the good
 *          run of the same scenario runs the same script without it); see Flow.java
 * Logs never contain coordinates or other personal data.
 */
public class Main extends Activity {
    static final String T = "LfProbe";
    final Handler main = new Handler(Looper.getMainLooper());

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        TextView v = new TextView(this);
        v.setText("Logveer probe");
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
        } else if ("http".equals(mode)) {
            new Thread(this::http, "feed-loader").start();
        } else if ("mem".equals(mode)) {
            boolean oom = getIntent().getBooleanExtra("oom", false);
            main.postDelayed(() -> mem(oom), 800);
        } else if ("flow".equals(mode)) {
            new Flow(main, getIntent().getStringExtra("scenario"),
                    getIntent().getBooleanExtra("fault", false)).start();
            return;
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

    void http() {
        int ok = 0;
        for (int page = 1; page <= 5; page++) {
            long t0 = SystemClock.uptimeMillis();
            HttpURLConnection c = null;
            try {
                c = (HttpURLConnection) new URL("http://127.0.0.1:18080/v1/feed?page=" + page).openConnection();
                c.setConnectTimeout(3000);
                c.setReadTimeout(3000);
                int code = c.getResponseCode();
                long ms = SystemClock.uptimeMillis() - t0;
                InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream();
                String body = "";
                if (in != null) {
                    try (BufferedReader r = new BufferedReader(new InputStreamReader(in))) {
                        String line = r.readLine();
                        body = line == null ? "" : line;
                    }
                }
                Log.i(T, "GET /v1/feed page=" + page + " status=" + code + " latency=" + ms + "ms");
                if (code >= 500) {
                    Log.e(T, "feed page " + page + " failed: HTTP " + code + " " + body);
                } else {
                    Log.d(T, "feed page " + page + " parsed " + body.length() + " bytes");
                    ok++;
                }
            } catch (IOException e) {
                Log.e(T, "feed page " + page + " request error", e);
            } finally {
                if (c != null) {
                    c.disconnect();
                }
            }
        }
        if (ok == 5) {
            Log.i(T, "feed loaded: 5 pages");
        } else {
            Log.w(T, "feed incomplete: " + ok + " of 5 pages, showing cached feed");
        }
    }

    final List<byte[]> cache = new ArrayList<>();

    void mem(boolean oom) {
        Runtime rt = Runtime.getRuntime();
        Log.i(T, "heap limit " + (rt.maxMemory() >> 20) + " MB");
        int blocks = oom ? Integer.MAX_VALUE : 4;
        for (int i = 1; i <= blocks; i++) {
            byte[] b = new byte[8 << 20];
            b[i % b.length] = 1;
            cache.add(b);
            Log.d(T, "image cache grew to " + (i * 8) + " MB");
        }
        cache.clear();
        Log.i(T, "image cache trimmed");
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
