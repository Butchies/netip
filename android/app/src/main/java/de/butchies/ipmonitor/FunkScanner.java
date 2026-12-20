package de.butchies.ipmonitor;

import android.bluetooth.BluetoothAdapter;
import android.bluetooth.BluetoothManager;
import android.bluetooth.le.BluetoothLeScanner;
import android.bluetooth.le.ScanCallback;
import android.bluetooth.le.ScanRecord;
import android.bluetooth.le.ScanResult;
import android.content.Context;
import android.content.pm.PackageManager;
import android.net.wifi.WifiManager;
import android.os.Build;
import android.util.SparseArray;

import org.json.JSONArray;
import org.json.JSONObject;

import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/** Sucht WLAN-Netze und Bluetooth-Geraete in Reichweite und meldet sie an den Server (nur solange die App offen ist). */
class FunkScanner {
    private final Context ctx;
    private final String base;
    private final String code;
    private volatile boolean running;
    private Thread thread;

    FunkScanner(Context c, String baseUrl, String zugangscode) {
        ctx = c.getApplicationContext();
        base = baseUrl;
        code = zugangscode;
    }

    void start() {
        if (running) return;
        running = true;
        thread = new Thread(new Runnable() {
            public void run() { loop(); }
        });
        thread.setDaemon(true);
        thread.start();
    }

    void stop() {
        running = false;
        if (thread != null) thread.interrupt();
    }

    private boolean has(String perm) {
        return ctx.checkSelfPermission(perm) == PackageManager.PERMISSION_GRANTED;
    }

    private void loop() {
        while (running) {
            int wait = 30;
            try {
                JSONObject v = new JSONObject(http("GET", "api/funk", null));
                JSONObject cfg = v.getJSONObject("cfg");
                wait = Math.max(15, cfg.optInt("intervall", 30));
                if (cfg.optBoolean("auto", true)) {
                    JSONArray list = new JSONArray();
                    JSONArray arten = new JSONArray();
                    JSONObject status = new JSONObject();
                    if (cfg.optBoolean("wlan", true)) scanWifi(list, arten, status);
                    if (cfg.optBoolean("ble", true)) scanBle(list, arten, status);
                    if (arten.length() > 0 || status.length() > 0) {
                        JSONObject body = new JSONObject();
                        body.put("quelle", Build.MODEL == null ? "Handy" : Build.MODEL);
                        body.put("liste", list);
                        body.put("arten", arten);
                        body.put("status", status);
                        http("POST", "api/funk/scan", body.toString());
                    }
                }
            } catch (InterruptedException e) {
                return;
            } catch (Exception ignored) {
            }
            try {
                Thread.sleep(wait * 1000L);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private String http(String method, String path, String body) throws Exception {
        HttpURLConnection c = (HttpURLConnection) new URL(base + path).openConnection();
        c.setRequestMethod(method);
        c.setConnectTimeout(8000);
        c.setReadTimeout(15000);
        c.setRequestProperty("X-Token", code);
        if (body != null) {
            c.setDoOutput(true);
            c.setRequestProperty("Content-Type", "application/json");
            OutputStream o = c.getOutputStream();
            o.write(body.getBytes("UTF-8"));
            o.close();
        }
        InputStream in = c.getInputStream();
        java.io.ByteArrayOutputStream b = new java.io.ByteArrayOutputStream();
        byte[] buf = new byte[4096];
        int n;
        while ((n = in.read(buf)) > 0) b.write(buf, 0, n);
        in.close();
        return b.toString("UTF-8");
    }

    private static int kanal(int mhz) {
        if (mhz >= 2412 && mhz <= 2484) return mhz == 2484 ? 14 : (mhz - 2407) / 5;
        if (mhz >= 5000) return (mhz - 5000) / 5;
        return 0;
    }

    @SuppressWarnings("deprecation")
    private void scanWifi(JSONArray out, JSONArray arten, JSONObject status) throws Exception {
        if (!has("android.permission.ACCESS_FINE_LOCATION")) {
            status.put("wlan", "Standort-Erlaubnis fehlt (nötig für die WLAN-Suche).");
            return;
        }
        WifiManager wm = (WifiManager) ctx.getSystemService(Context.WIFI_SERVICE);
        if (wm == null || !wm.isWifiEnabled()) {
            status.put("wlan", "WLAN ist am Handy ausgeschaltet.");
            return;
        }
        try {
            wm.startScan();
        } catch (Exception ignored) {
        }
        Thread.sleep(3000);
        List<android.net.wifi.ScanResult> res = wm.getScanResults();
        for (android.net.wifi.ScanResult r : res) {
            JSONObject o = new JSONObject();
            String ssid = r.SSID == null ? "" : r.SSID;
            o.put("typ", "wlan");
            o.put("name", ssid.isEmpty() ? "(verstecktes Netz)" : ssid);
            o.put("mac", r.BSSID == null ? "" : r.BSSID.toLowerCase());
            o.put("rssi", r.level);
            o.put("kanal", String.valueOf(kanal(r.frequency)));
            String cap = r.capabilities == null ? "" : r.capabilities;
            o.put("sicher", cap.contains("WPA3") ? "WPA3" : cap.contains("WPA2") ? "WPA2" : cap.contains("WPA") ? "WPA" : cap.contains("WEP") ? "WEP" : "offen");
            out.put(o);
        }
        arten.put("wlan");
        status.put("wlan", "ok");
    }

    private static String hersteller(int id) {
        switch (id) {
            case 0x004C: return "Apple";
            case 0x0006: return "Microsoft";
            case 0x0075: return "Samsung";
            case 0x00E0: return "Google";
            case 0x0087: return "Garmin";
            case 0x0157: return "Huami (Amazfit/Xiaomi)";
            case 0x038F: return "Xiaomi";
            case 0x02E5: return "Espressif (ESP32)";
            case 0x0171: return "Amazon";
            case 0x009E: return "Bose";
            case 0x0310: return "Bose";
            default: return "";
        }
    }

    private void scanBle(JSONArray out, JSONArray arten, JSONObject status) throws Exception {
        boolean neu = Build.VERSION.SDK_INT >= 31;
        if (neu && !has("android.permission.BLUETOOTH_SCAN")) {
            status.put("ble", "Bluetooth-Erlaubnis („Geräte in der Nähe“) fehlt.");
            return;
        }
        if (!has("android.permission.ACCESS_FINE_LOCATION")) {
            status.put("ble", "Standort-Erlaubnis fehlt (nötig für die Bluetooth-Suche).");
            return;
        }
        BluetoothManager bm = (BluetoothManager) ctx.getSystemService(Context.BLUETOOTH_SERVICE);
        BluetoothAdapter ad = bm == null ? null : bm.getAdapter();
        if (ad == null || !ad.isEnabled()) {
            status.put("ble", "Bluetooth ist am Handy ausgeschaltet.");
            return;
        }
        BluetoothLeScanner sc = ad.getBluetoothLeScanner();
        if (sc == null) {
            status.put("ble", "Bluetooth-Suche nicht verfügbar.");
            return;
        }
        final Map<String, JSONObject> found = new HashMap<String, JSONObject>();
        ScanCallback cb = new ScanCallback() {
            @Override
            public void onScanResult(int type, ScanResult r) {
                try {
                    JSONObject o = new JSONObject();
                    ScanRecord rec = r.getScanRecord();
                    String name = rec == null ? null : rec.getDeviceName();
                    String her = "";
                    if (rec != null) {
                        SparseArray<byte[]> m = rec.getManufacturerSpecificData();
                        for (int i = 0; m != null && i < m.size() && her.isEmpty(); i++) her = hersteller(m.keyAt(i));
                    }
                    o.put("typ", "ble");
                    o.put("name", name == null || name.isEmpty() ? "(ohne Namen)" : name);
                    o.put("mac", r.getDevice().getAddress().toLowerCase());
                    o.put("rssi", r.getRssi());
                    o.put("hersteller", her);
                    synchronized (found) {
                        found.put(r.getDevice().getAddress(), o);
                    }
                } catch (Exception ignored) {
                }
            }
        };
        sc.startScan(cb);
        Thread.sleep(6000);
        try {
            sc.stopScan(cb);
        } catch (Exception ignored) {
        }
        synchronized (found) {
            for (JSONObject o : found.values()) out.put(o);
        }
        arten.put("ble");
        status.put("ble", "ok");
    }
}
