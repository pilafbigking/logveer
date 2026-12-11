package dev.logveer.probe;

import android.os.Handler;
import android.os.SystemClock;
import android.util.Log;
import java.io.IOException;
import java.io.InputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Locale;
import java.util.Random;

/**
 * Scripted app session for the dual-phone silent-fault benchmark
 * (bench/android/lf_dual.ps1). Good and bad runs of a scenario run this same
 * script; "fault"=true changes only the step named by the scenario:
 *
 *   missing  the sync commit callback never fires (A -> B, no C)
 *   order    AuthClient initialises before ConfigStore
 *   slow     cache warm-up takes 3 s longer
 *   retry    GET /v1/profile is answered 503 and retried 40 times (Warn)
 *   noise    both runs log the same analytics errors; the bad run lacks the
 *            "token refreshed" Info line
 *   degrade  frame rate and upload throughput drop
 *   crash    the sync step throws (control: grep finds this)
 *   same     no fault (good vs good)
 *
 * Faults log at Info/Warn only (except crash and the shared noise errors).
 * Requests go to the local test server (bench/android/lf_server.py) through
 * `adb reverse`, i.e. over USB: no Wi-Fi or mobile data is used.
 */
final class Flow extends Thread {
    private final Handler main;
    private final String scenario;
    private final boolean fault;
    private final Random rnd = new Random();
    private volatile boolean running = true;

    Flow(Handler main, String scenario, boolean fault) {
        super("app-flow");
        this.main = main;
        this.scenario = scenario == null ? "same" : scenario;
        this.fault = fault;
    }

    private boolean is(String s) {
        return fault && scenario.equals(s);
    }

    private int jit(int base, int spread) {
        return base + rnd.nextInt(spread + 1);
    }

    @Override
    public void run() {
        Log.i("PrSession", "session start build=1.4.2 scenario=" + scenario);
        heartbeat(1);
        if (scenario.equals("noise")) {
            analyticsNoise();
        }
        SystemClock.sleep(300);

        // init: A = ConfigStore, B = AuthClient
        if (is("order")) {
            initAuth();
            initConfig();
        } else {
            initConfig();
            initAuth();
        }
        Log.i("PrSync", "engine ready schema=7 store=feed.db");
        Log.i("PrSession", "init complete in " + jit(38, 12) + "ms");
        SystemClock.sleep(500);

        get("/v1/config", "PrConfig");
        SystemClock.sleep(300);
        if (is("retry")) {
            for (int i = 1; i <= 40; i++) {
                int code = status("/v1/profile?flaky=1");
                Log.w("PrNet", "GET /v1/profile status=" + code + ", retry " + i + "/40 in 150ms");
                SystemClock.sleep(150);
            }
        }
        get("/v1/profile", "PrAuth");
        SystemClock.sleep(500);

        // sync: A = started, B = data received, C = committed (callback)
        Log.i("PrSync", "sync started cursor=" + Long.toHexString(System.currentTimeMillis()));
        int items = 0;
        for (int page = 1; page <= 5; page++) {
            if (get("/v1/feed?page=" + page, "PrSync") > 0) {
                items += 20;
            }
        }
        Log.i("PrSync", "sync data received items=" + items + " pages=5");
        if (is("crash")) {
            throw new IllegalStateException("feed cursor out of range: items=" + items);
        }
        final int n = items;
        if (!is("missing")) {
            main.postDelayed(() -> {
                Log.i("PrSync", "sync committed rev=" + jit(4100, 50) + " items=" + n);
                Log.i("PrSession", "feed shown items=" + n);
            }, 200);
        }
        SystemClock.sleep(1000);

        Log.i("PrAuth", "token refresh requested");
        SystemClock.sleep(jit(120, 40));
        if (!is("noise")) {
            Log.i("PrAuth", "token refreshed expires_in=3600");
        }
        SystemClock.sleep(500);

        Log.i("PrCache", "warm start entries=240");
        SystemClock.sleep(is("slow") ? jit(3040, 30) : jit(40, 30));
        Log.i("PrCache", "warm done entries=240");
        SystemClock.sleep(300);

        boolean low = is("degrade");
        int chunk = 0;
        for (int i = 0; i < 12; i++) {
            SystemClock.sleep(3000);
            double fps = low ? 22 + rnd.nextDouble() * 5 : 57 + rnd.nextDouble() * 3;
            Log.i("PrRender", String.format(Locale.ROOT, "frame stats fps=%.1f jank=%d frames=%d",
                    fps, rnd.nextInt(3), (int) (fps * 3)));
            if (i % 2 == 1) {
                chunk++;
                double mbps = low ? 2.6 + rnd.nextDouble() : 11.5 + rnd.nextDouble() * 2;
                Log.i("PrUpload", String.format(Locale.ROOT, "chunk %d/6 sent 2.0 MB throughput=%.1f MB/s",
                        chunk, mbps));
            }
        }
        Log.i("PrSession", "session end uploads=" + chunk);
        running = false;
    }

    private void initConfig() {
        Log.i("PrConfig", "store loaded keys=14 in " + jit(2, 3) + "ms");
    }

    private void initAuth() {
        Log.i("PrAuth", "client ready token_cached=true");
    }

    private void heartbeat(int seq) {
        main.postDelayed(() -> {
            if (!running) {
                return;
            }
            Log.i("PrBeat", "heartbeat seq=" + seq + " queue=" + rnd.nextInt(4));
            heartbeat(seq + 1);
        }, 2000);
    }

    private void analyticsNoise() {
        main.postDelayed(() -> {
            if (!running) {
                return;
            }
            Log.e("PrAnalytics", "upload batch failed: endpoint unreachable host=metrics.invalid");
            analyticsNoise();
        }, 2500);
    }

    /** GET and log at Info; returns bytes read, or -1 (logged at Warn). */
    private int get(String path, String tag) {
        long t0 = SystemClock.uptimeMillis();
        HttpURLConnection c = null;
        try {
            c = open(path);
            int code = c.getResponseCode();
            int len = 0;
            try (InputStream in = code >= 400 ? c.getErrorStream() : c.getInputStream()) {
                byte[] buf = new byte[4096];
                for (int r; in != null && (r = in.read(buf)) > 0; ) {
                    len += r;
                }
            }
            String p = path.contains("?") ? path.substring(0, path.indexOf('?')) : path;
            Log.i(tag, "GET " + p + " status=" + code + " bytes=" + len
                    + " latency=" + (SystemClock.uptimeMillis() - t0) + "ms");
            return code < 400 ? len : -1;
        } catch (IOException e) {
            Log.w(tag, "GET " + path + " io: " + e.getClass().getSimpleName());
            return -1;
        } finally {
            if (c != null) {
                c.disconnect();
            }
        }
    }

    private int status(String path) {
        HttpURLConnection c = null;
        try {
            c = open(path);
            return c.getResponseCode();
        } catch (IOException e) {
            return -1;
        } finally {
            if (c != null) {
                c.disconnect();
            }
        }
    }

    private static HttpURLConnection open(String path) throws IOException {
        HttpURLConnection c = (HttpURLConnection) new URL("http://127.0.0.1:18080" + path).openConnection();
        c.setConnectTimeout(3000);
        c.setReadTimeout(3000);
        return c;
    }
}
