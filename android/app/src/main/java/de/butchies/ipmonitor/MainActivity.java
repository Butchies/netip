package de.butchies.ipmonitor;

import android.app.Activity;
import android.app.KeyguardManager;
import android.content.Intent;
import android.hardware.biometrics.BiometricPrompt;
import android.os.Build;
import android.os.CancellationSignal;
import android.widget.Toast;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.graphics.Typeface;
import android.graphics.drawable.GradientDrawable;
import android.os.Bundle;
import android.os.Handler;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.view.Window;
import android.view.WindowManager;
import android.view.animation.AlphaAnimation;
import android.webkit.CookieManager;
import android.webkit.JavascriptInterface;
import android.webkit.WebResourceError;
import android.webkit.WebResourceResponse;
import android.util.Base64;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.HttpURLConnection;
import java.net.URL;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.webkit.WebChromeClient;
import android.webkit.JsResult;
import android.webkit.JsPromptResult;
import android.app.AlertDialog;
import android.content.DialogInterface;
import android.widget.Button;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** IP Monitor fuers Handy: Die gesamte Oberflaeche steckt in der App (assets), vom NAS-Server kommen nur die Daten (/api/...). */
public class MainActivity extends Activity {
    private static final String HOME_URL = "http://192.168.178.25:8766/";
    private static final String AWAY_URL = "http://ipmonitor.duckdns.org:8766/";
    private static final int BLUE = Color.parseColor("#2F6BFF");
    private static final int BLUE2 = Color.parseColor("#1E4FD8");
    private static final int BG = Color.parseColor("#F3F7FD");
    private static final int INK = Color.parseColor("#0F1F3D");
    private static final int MUTED = Color.parseColor("#5B6B86");

    private SharedPreferences prefs;
    private FrameLayout root;
    private WebView web;
    private View login;
    private View splash;
    private View errorView;
    private EditText urlIn;
    private EditText codeIn;
    private TextView loginMsg;
    private Button swHome;
    private Button swAway;
    private String mode = "home";
    private boolean pageOk;
    private TextView gear;
    private String baseUrl = "";
    private static final String APP_HOST = "app.local";
    private int netFail = 0;
    private View lockView;
    private long pausedAt = 0;
    private boolean unlocked = false;
    private static final int REQ_CRED = 77;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("ipm", MODE_PRIVATE);
        Window w = getWindow();
        w.addFlags(WindowManager.LayoutParams.FLAG_DRAWS_SYSTEM_BAR_BACKGROUNDS);
        w.setStatusBarColor(BLUE);
        w.setNavigationBarColor(BG);

        root = new FrameLayout(this);
        root.setBackgroundColor(BG);
        setContentView(root);

        buildWeb();
        buildError();
        buildGear();
        buildLogin();
        buildSplash();
        buildLock();

        if (prefs.getString("code", "").isEmpty()) {
            showLogin("");
            hideSplashLater(900);
        } else if (prefs.getBoolean("bio", false)) {
            lockNow();
            hideSplashLater(600);
        } else {
            unlocked = true;
            connect();
            hideSplashLater(1400);
        }
    }

    // ---- Fingerabdruck-Sperre ----
    private void buildLock() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER);
        l.setPadding(dp(30), dp(30), dp(30), dp(30));
        l.setBackground(new GradientDrawable(GradientDrawable.Orientation.TL_BR, new int[]{BLUE, BLUE2}));
        TextView ic = text("\uD83D\uDD12", 54, Color.WHITE, false);
        ic.setGravity(Gravity.CENTER);
        TextView t = text("IP Monitor ist gesperrt", 22, Color.WHITE, true);
        t.setGravity(Gravity.CENTER);
        t.setPadding(0, dp(12), 0, dp(24));
        Button b = button("Mit Fingerabdruck entsperren", false);
        b.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { askBio(); }
        });
        l.addView(ic);
        l.addView(t);
        l.addView(b, new LinearLayout.LayoutParams(dp(280), dp(54)));
        l.setVisibility(View.GONE);
        lockView = l;
        root.addView(l, new FrameLayout.LayoutParams(-1, -1));
    }

    private void lockNow() {
        unlocked = false;
        web.setVisibility(View.INVISIBLE);
        lockView.setVisibility(View.VISIBLE);
        askBio();
    }

    private void unlockOk() {
        lockView.setVisibility(View.GONE);
        if (!unlocked) {
            unlocked = true;
            if (web.getUrl() == null || baseUrl.isEmpty()) connect();
            else web.setVisibility(View.VISIBLE);
        }
    }

    /** Fingerabdruck (oder Display-Sperre als Ersatz) abfragen. ok = bei Erfolg ausfuehren. */
    private void askBio() {
        if (Build.VERSION.SDK_INT >= 28) {
            try {
                BiometricPrompt.AuthenticationCallback cb = new BiometricPrompt.AuthenticationCallback() {
                    @Override
                    public void onAuthenticationSucceeded(BiometricPrompt.AuthenticationResult r) { onBioResult(true); }
                    @Override
                    public void onAuthenticationError(int code, CharSequence msg) { onBioResult(false); }
                };
                BiometricPrompt.Builder b = new BiometricPrompt.Builder(this).setTitle("IP Monitor entsperren").setSubtitle("Fingerabdruck auflegen");
                if (Build.VERSION.SDK_INT >= 30) {
                    b.setAllowedAuthenticators(android.hardware.biometrics.BiometricManager.Authenticators.BIOMETRIC_STRONG
                            | android.hardware.biometrics.BiometricManager.Authenticators.DEVICE_CREDENTIAL);
                } else {
                    b.setNegativeButton("Abbrechen", getMainExecutor(), new android.content.DialogInterface.OnClickListener() {
                        public void onClick(android.content.DialogInterface d, int w) { onBioResult(false); }
                    });
                }
                b.build().authenticate(new CancellationSignal(), getMainExecutor(), cb);
                return;
            } catch (Exception e) {
                Toast.makeText(this, "Fingerabdruck nicht verfügbar: " + e.getMessage(), Toast.LENGTH_LONG).show();
            }
        }
        try {
            KeyguardManager km = (KeyguardManager) getSystemService(KEYGUARD_SERVICE);
            Intent i = km.createConfirmDeviceCredentialIntent("IP Monitor entsperren", "Display-Sperre eingeben");
            if (i != null) {
                startActivityForResult(i, REQ_CRED);
                return;
            }
        } catch (Exception ignored) {
        }
        onBioResult(true);       // keine Sperre eingerichtet: nicht aussperren
    }

    private Runnable bioThen = null;

    private void onBioResult(boolean ok) {
        if (bioThen != null) {
            Runnable r = bioThen;
            bioThen = null;
            if (ok) r.run();
            return;
        }
        if (ok) unlockOk();
    }

    @Override
    protected void onActivityResult(int req, int res, Intent data) {
        super.onActivityResult(req, res, data);
        if (req == REQ_CRED) onBioResult(res == RESULT_OK);
    }

    @Override
    protected void onPause() {
        super.onPause();
        pausedAt = System.currentTimeMillis();
    }

    @Override
    protected void onResume() {
        super.onResume();
        if (prefs != null && prefs.getBoolean("bio", false) && unlocked && pausedAt > 0
                && System.currentTimeMillis() - pausedAt > 30000 && login.getVisibility() != View.VISIBLE) {
            lockNow();
        }
    }

    /** Menue-Punkt: Fingerabdruck-Sperre an/aus (beim Einschalten erst einmal bestaetigen). */
    private void toggleBio() {
        final boolean on = !prefs.getBoolean("bio", false);
        bioThen = new Runnable() {
            public void run() {
                prefs.edit().putBoolean("bio", on).apply();
                Toast.makeText(MainActivity.this, on ? "Fingerabdruck-Sperre ist AN" : "Fingerabdruck-Sperre ist AUS", Toast.LENGTH_LONG).show();
            }
        };
        askBio();
    }

    private int dp(int v) {
        return (int) (v * getResources().getDisplayMetrics().density + 0.5f);
    }

    private TextView text(String t, int sp, int color, boolean bold) {
        TextView v = new TextView(this);
        v.setText(t);
        v.setTextSize(sp);
        v.setTextColor(color);
        if (bold) v.setTypeface(Typeface.DEFAULT_BOLD);
        return v;
    }

    private Button button(String t, boolean primary) {
        Button bt = new Button(this);
        bt.setText(t);
        bt.setAllCaps(false);
        bt.setTextSize(16);
        bt.setTypeface(Typeface.DEFAULT_BOLD);
        bt.setTextColor(primary ? Color.WHITE : BLUE2);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(14));
        g.setColor(primary ? BLUE : Color.parseColor("#E8F0FF"));
        bt.setBackground(g);
        return bt;
    }

    private EditText field(String hint, boolean password) {
        EditText e = new EditText(this);
        e.setHint(hint);
        e.setSingleLine(true);
        e.setTextColor(INK);
        e.setTextSize(16);
        e.setInputType(password ? (InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_PASSWORD)
                : (InputType.TYPE_CLASS_TEXT | InputType.TYPE_TEXT_VARIATION_URI));
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(12));
        g.setColor(Color.WHITE);
        g.setStroke(dp(2), Color.parseColor("#DCE6F7"));
        e.setBackground(g);
        e.setPadding(dp(14), dp(12), dp(14), dp(12));
        return e;
    }

    private void buildWeb() {
        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        web.setBackgroundColor(BG);
        web.addJavascriptInterface(new Object() {
            @JavascriptInterface
            public void settings() {
                runOnUiThread(new Runnable() {
                    public void run() { showLogin(""); }
                });
            }
            @JavascriptInterface
            public void bio() {
                runOnUiThread(new Runnable() {
                    public void run() { toggleBio(); }
                });
            }
            @JavascriptInterface
            public boolean bioOn() { return prefs.getBoolean("bio", false); }
            @JavascriptInterface
            public void req(final int id, final String method, final String path, final String body) {
                new Thread(new Runnable() {
                    public void run() { doReq(id, method, path, body); }
                }).start();
            }
        }, "IPMApp");
        CookieManager.getInstance().setAcceptCookie(true);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public WebResourceResponse shouldInterceptRequest(WebView v, WebResourceRequest r) {
                return serve(r);
            }

            @Override
            public void onPageFinished(WebView v, String url) {
                if (pageOk) v.setVisibility(View.VISIBLE);
                // Auf den eingebauten Seiten (/m, /wohnung) gibt es Menue/Zurueck; nur auf der alten Hauptseite bleibt das Zahnrad
                if (gear != null) {
                    String path = android.net.Uri.parse(url).getPath();
                    gear.setVisibility("/".equals(path) ? View.VISIBLE : View.GONE);
                }
            }
        });
        // Ohne WebChromeClient ignoriert Android alert/confirm/prompt: dann tun "Umbenennen", "Gesehen" usw. nichts
        web.setWebChromeClient(new WebChromeClient() {
            @Override
            public boolean onJsAlert(WebView v, String url, String message, final JsResult result) {
                new AlertDialog.Builder(MainActivity.this).setMessage(message).setCancelable(false)
                    .setPositiveButton("OK", new DialogInterface.OnClickListener() {
                        public void onClick(DialogInterface d, int w) { result.confirm(); }
                    }).show();
                return true;
            }
            @Override
            public boolean onJsConfirm(WebView v, String url, String message, final JsResult result) {
                new AlertDialog.Builder(MainActivity.this).setMessage(message).setCancelable(false)
                    .setPositiveButton("OK", new DialogInterface.OnClickListener() {
                        public void onClick(DialogInterface d, int w) { result.confirm(); }
                    })
                    .setNegativeButton("Abbrechen", new DialogInterface.OnClickListener() {
                        public void onClick(DialogInterface d, int w) { result.cancel(); }
                    }).show();
                return true;
            }
            @Override
            public boolean onJsPrompt(WebView v, String url, String message, String def, final JsPromptResult result) {
                final EditText in = new EditText(MainActivity.this);
                in.setSingleLine(true);
                in.setText(def == null ? "" : def);
                in.setSelection(in.getText().length());
                new AlertDialog.Builder(MainActivity.this).setMessage(message).setView(in).setCancelable(false)
                    .setPositiveButton("OK", new DialogInterface.OnClickListener() {
                        public void onClick(DialogInterface d, int w) { result.confirm(in.getText().toString()); }
                    })
                    .setNegativeButton("Abbrechen", new DialogInterface.OnClickListener() {
                        public void onClick(DialogInterface d, int w) { result.cancel(); }
                    }).show();
                return true;
            }
        });
        web.setVisibility(View.INVISIBLE);
        root.addView(web, new FrameLayout.LayoutParams(-1, -1));
    }

    private void buildError() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER);
        l.setPadding(dp(30), dp(30), dp(30), dp(30));
        l.setBackgroundColor(BG);
        TextView t = text("Keine Verbindung", 24, INK, true);
        TextView m = text("Der IP Monitor ist nicht erreichbar. Prüfe WLAN/Mobilfunk und die Adresse.", 15, MUTED, false);
        m.setPadding(0, dp(10), 0, dp(24));
        m.setGravity(Gravity.CENTER);
        Button retry = button("Erneut versuchen", true);
        Button change = button("Adresse ändern", false);
        l.addView(t);
        l.addView(m);
        l.addView(retry, new LinearLayout.LayoutParams(dp(240), dp(52)));
        LinearLayout.LayoutParams lp = new LinearLayout.LayoutParams(dp(240), dp(52));
        lp.topMargin = dp(12);
        l.addView(change, lp);
        retry.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { connect(); }
        });
        change.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { showLogin(""); }
        });
        l.setVisibility(View.GONE);
        errorView = l;
        root.addView(l, new FrameLayout.LayoutParams(-1, -1));
    }

    private void buildGear() {
        TextView g = text("\u2699", 20, Color.WHITE, false);
        gear = g;
        g.setGravity(Gravity.CENTER);
        GradientDrawable bg = new GradientDrawable();
        bg.setShape(GradientDrawable.OVAL);
        bg.setColor(Color.parseColor("#CC2F6BFF"));
        g.setBackground(bg);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(dp(42), dp(42), Gravity.BOTTOM | Gravity.END);
        lp.setMargins(0, 0, dp(14), dp(18));
        root.addView(g, lp);
        g.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { showLogin(""); }
        });
    }

    private void buildLogin() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER_VERTICAL);
        l.setPadding(dp(28), dp(24), dp(28), dp(24));
        l.setBackgroundColor(BG);
        TextView t = text("IP Monitor", 30, INK, true);
        TextView sub = text("Mit deinem Server verbinden. Alle Geräte und Einstellungen kommen von dort.", 15, MUTED, false);
        sub.setPadding(0, dp(6), 0, dp(22));
        LinearLayout sw = new LinearLayout(this);
        sw.setOrientation(LinearLayout.HORIZONTAL);
        swHome = button("Zuhause (WLAN)", true);
        swAway = button("Unterwegs (Internet)", false);
        swHome.setTextSize(14);
        swAway.setTextSize(14);
        LinearLayout.LayoutParams l1 = new LinearLayout.LayoutParams(0, dp(48), 1f);
        l1.rightMargin = dp(6);
        LinearLayout.LayoutParams l2 = new LinearLayout.LayoutParams(0, dp(48), 1f);
        sw.addView(swHome, l1);
        sw.addView(swAway, l2);
        swHome.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { pickMode("home"); }
        });
        swAway.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { pickMode("away"); }
        });
        urlIn = field("Adresse, z. B. http://192.168.178.25:8766/", false);
        codeIn = field("Zugangscode", true);
        loginMsg = text("", 14, Color.parseColor("#E5384A"), true);
        loginMsg.setPadding(0, dp(10), 0, dp(4));
        Button go = button("Verbinden", true);
        TextView hint = text("Zu Hause: mit dem WLAN verbinden (nicht Mobilfunk) und http://192.168.178.25:8766/ nutzen. Unterwegs: deine Internet-Adresse.", 13, MUTED, false);
        hint.setPadding(0, dp(14), 0, 0);
        l.addView(t);
        l.addView(sub);
        l.addView(sw, new LinearLayout.LayoutParams(-1, -2));
        LinearLayout.LayoutParams up = new LinearLayout.LayoutParams(-1, -2);
        up.topMargin = dp(12);
        l.addView(urlIn, up);
        LinearLayout.LayoutParams cp = new LinearLayout.LayoutParams(-1, -2);
        cp.topMargin = dp(12);
        l.addView(codeIn, cp);
        l.addView(loginMsg);
        l.addView(go, new LinearLayout.LayoutParams(-1, dp(54)));
        l.addView(hint);
        go.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { saveLogin(); }
        });
        ScrollView sv = new ScrollView(this);
        sv.setFillViewport(true);
        sv.setBackgroundColor(BG);
        sv.addView(l, new FrameLayout.LayoutParams(-1, -2));
        sv.setVisibility(View.GONE);
        login = sv;
        root.addView(sv, new FrameLayout.LayoutParams(-1, -1));
    }

    private void buildSplash() {
        LinearLayout l = new LinearLayout(this);
        l.setOrientation(LinearLayout.VERTICAL);
        l.setGravity(Gravity.CENTER);
        l.setBackground(new GradientDrawable(GradientDrawable.Orientation.TL_BR, new int[]{BLUE, BLUE2}));
        TextView ring = text("\u25C9", 64, Color.WHITE, false);
        ring.setGravity(Gravity.CENTER);
        TextView t = text("IP Monitor", 30, Color.WHITE, true);
        t.setGravity(Gravity.CENTER);
        TextView s = text("Alle Geräte auf einen Blick", 15, Color.parseColor("#D5E4FF"), false);
        s.setGravity(Gravity.CENTER);
        l.addView(ring);
        l.addView(t);
        l.addView(s);
        splash = l;
        root.addView(l, new FrameLayout.LayoutParams(-1, -1));
        AlphaAnimation a = new AlphaAnimation(0f, 1f);
        a.setDuration(500);
        ring.startAnimation(a);
    }

    private void hideSplashLater(int ms) {
        new Handler().postDelayed(new Runnable() {
            public void run() {
                AlphaAnimation a = new AlphaAnimation(1f, 0f);
                a.setDuration(350);
                splash.startAnimation(a);
                splash.setVisibility(View.GONE);
            }
        }, ms);
    }

    private String urlFor(String m) {
        return prefs.getString("url_" + m, m.equals("home") ? HOME_URL : AWAY_URL);
    }

    private void paintSwitch() {
        boolean home = mode.equals("home");
        setBtn(swHome, home);
        setBtn(swAway, !home);
    }

    private void setBtn(Button bt, boolean on) {
        bt.setTextColor(on ? Color.WHITE : BLUE2);
        GradientDrawable g = new GradientDrawable();
        g.setCornerRadius(dp(14));
        g.setColor(on ? BLUE : Color.parseColor("#E8F0FF"));
        bt.setBackground(g);
    }

    private void pickMode(String m) {
        mode = m;
        urlIn.setText(urlFor(m));
        paintSwitch();
    }

    private void showLogin(String msg) {
        mode = prefs.getString("mode", "home");
        urlIn.setText(urlFor(mode));
        paintSwitch();
        codeIn.setText("");
        loginMsg.setText(msg);
        errorView.setVisibility(View.GONE);
        login.setVisibility(View.VISIBLE);
    }

    private void saveLogin() {
        String u = urlIn.getText().toString().trim();
        String c = codeIn.getText().toString().trim();
        if (u.isEmpty() || c.isEmpty()) {
            loginMsg.setText("Bitte Adresse und Zugangscode eintragen.");
            return;
        }
        if (!u.startsWith("http")) u = "http://" + u;
        if (!u.endsWith("/")) u = u + "/";
        prefs.edit().putString("url_" + mode, u).putString("mode", mode).putString("url", u).putString("code", c).apply();
        login.setVisibility(View.GONE);
        connect();
    }

    /** Zugangscode als Cookie setzen und die Server-Seite laden: so entfaellt die Web-Anmeldung. */
    private void connect() {
        String u = prefs.getString("url", HOME_URL);
        String c = prefs.getString("code", "");
        errorView.setVisibility(View.GONE);
        pageOk = true;
        CookieManager cm = CookieManager.getInstance();
        try {
            cm.setCookie(u, "ipm_t=" + java.net.URLEncoder.encode(c, "UTF-8") + "; Path=/; Max-Age=31536000");
            cm.flush();
        } catch (Exception ignored) {
        }
        baseUrl = u;
        netFail = 0;
        web.loadUrl("http://" + APP_HOST + "/m");
    }

    private String cookieHeader() {
        try {
            return "ipm_t=" + java.net.URLEncoder.encode(prefs.getString("code", ""), "UTF-8");
        } catch (Exception e) {
            return "";
        }
    }

    private WebResourceResponse text(int code, String reason, String type, byte[] data) {
        WebResourceResponse r = new WebResourceResponse(type, "utf-8", code, reason, new java.util.HashMap<String, String>(), new ByteArrayInputStream(data));
        r.getResponseHeaders().put("Cache-Control", "no-store");
        return r;
    }

    /** Eigene Seiten kommen aus der App; /api/... (nur Lesen) geht an den Server. */
    private WebResourceResponse serve(WebResourceRequest r) {
        android.net.Uri u = r.getUrl();
        if (!APP_HOST.equals(u.getHost())) return null;
        String p = u.getPath() == null || u.getPath().isEmpty() ? "/" : u.getPath();
        try {
            if (p.startsWith("/api/")) {
                if (!"GET".equals(r.getMethod())) return text(405, "Method Not Allowed", "text/plain", new byte[0]);
                if (baseUrl.isEmpty()) return text(503, "Unavailable", "application/json", "{\"fehler\":\"Nicht verbunden\"}".getBytes("UTF-8"));
                String q = u.getEncodedQuery() == null ? "" : "?" + u.getEncodedQuery();
                HttpURLConnection c = (HttpURLConnection) new URL(baseUrl + p.substring(1) + q).openConnection();
                c.setConnectTimeout(8000);
                c.setReadTimeout(100000);
                c.setRequestProperty("Cookie", cookieHeader());
                int st = c.getResponseCode();
                InputStream in = st >= 400 ? c.getErrorStream() : c.getInputStream();
                String ct = c.getContentType() == null ? "application/octet-stream" : c.getContentType();
                java.util.HashMap<String, String> h = new java.util.HashMap<String, String>();
                h.put("Cache-Control", "no-store");
                String cd = c.getHeaderField("Content-Disposition");
                if (cd != null) h.put("Content-Disposition", cd);
                return new WebResourceResponse(ct.split(";")[0], "utf-8", st, st < 400 ? "OK" : "Error", h, in == null ? new ByteArrayInputStream(new byte[0]) : in);
            }
            String f = p.equals("/") ? "index.html" : p.equals("/m") ? "m.html" : p.equals("/wohnung") ? "wohnung.html" : p.equals("/wecken") ? "wecken.html" : p.equals("/pcsteuerung") ? "pcsteuerung.html" : p.equals("/icon.png") ? "icon.png" : null;
            if (f == null) return text(404, "Not Found", "text/plain", new byte[0]);
            if (f.endsWith(".html")) {
                byte[] page = freshPage(f, p);
                if (page != null) return new WebResourceResponse("text/html", "utf-8", new ByteArrayInputStream(page));
            }
            InputStream in = getAssets().open(f);
            WebResourceResponse resp = new WebResourceResponse(f.endsWith(".png") ? "image/png" : "text/html", "utf-8", in);
            return resp;
        } catch (Exception e) {
            noConnection();
            return text(503, "Unavailable", "application/json", "{\"fehler\":\"Server nicht erreichbar\"}".getBytes());
        }
    }

    /** Die Seiten kommen immer in der neuesten Fassung vom Server (damit die App nach Server-Updates nicht veraltet);
     *  ohne Verbindung die zuletzt geladene Fassung, sonst die in der App eingebaute. */
    private byte[] freshPage(String f, String path) {
        String marker = f.equals("index.html") ? "id=\"setbtn\"" : f.equals("m.html") ? "id=\"mbtn\"" : f.equals("wecken.html") ? "id=\"nm\"" : f.equals("pcsteuerung.html") ? "id=\"swsave\"" : "id=\"sv\"";
        java.io.File cache = new java.io.File(getFilesDir(), "page_" + f);
        try {
            if (!baseUrl.isEmpty()) {
                HttpURLConnection c = (HttpURLConnection) new URL(baseUrl + (path.equals("/") ? "" : path.substring(1))).openConnection();
                c.setConnectTimeout(2500);
                c.setReadTimeout(6000);
                c.setRequestProperty("Cookie", cookieHeader());
                if (c.getResponseCode() == 200) {
                    ByteArrayOutputStream bo = new ByteArrayOutputStream();
                    InputStream in = c.getInputStream();
                    byte[] buf = new byte[16384];
                    int n;
                    while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
                    String html = bo.toString("UTF-8");
                    if (html.contains(marker) && html.contains("<head>")) {
                        InputStream si = getAssets().open("shim.html");
                        ByteArrayOutputStream sb = new ByteArrayOutputStream();
                        while ((n = si.read(buf)) > 0) sb.write(buf, 0, n);
                        html = html.replace("<head>", "<head>" + sb.toString("UTF-8"));
                        byte[] out = html.getBytes("UTF-8");
                        try {
                            java.io.FileOutputStream fo = new java.io.FileOutputStream(cache);
                            fo.write(out);
                            fo.close();
                        } catch (Exception ignored) {
                        }
                        return out;
                    }
                }
            }
        } catch (Exception ignored) {
        }
        try {
            if (cache.exists()) {
                java.io.FileInputStream fi = new java.io.FileInputStream(cache);
                ByteArrayOutputStream bo = new ByteArrayOutputStream();
                byte[] buf = new byte[16384];
                int n;
                while ((n = fi.read(buf)) > 0) bo.write(buf, 0, n);
                fi.close();
                return bo.toByteArray();
            }
        } catch (Exception ignored) {
        }
        return null;
    }

    /** fetch('/api/...') der eingebauten Seiten: Anfrage (auch POST) an den Server, Antwort an die Seite zurueck. */
    private void doReq(final int id, String method, String path, String body) {
        int st = 503;
        String ct = "application/json";
        byte[] data = "{\"fehler\":\"Server nicht erreichbar\"}".getBytes();
        try {
            if (baseUrl.isEmpty()) throw new Exception("keine Adresse");
            HttpURLConnection c = (HttpURLConnection) new URL(baseUrl + path.substring(1)).openConnection();
            c.setConnectTimeout(8000);
            c.setReadTimeout(100000);
            c.setRequestMethod(method);
            c.setRequestProperty("Cookie", cookieHeader());
            if (!"GET".equals(method)) {
                c.setDoOutput(true);
                c.setRequestProperty("Content-Type", "application/json");
                OutputStream o = c.getOutputStream();
                o.write(body.getBytes("UTF-8"));
                o.close();
            }
            st = c.getResponseCode();
            InputStream in = st >= 400 ? c.getErrorStream() : c.getInputStream();
            ByteArrayOutputStream bo = new ByteArrayOutputStream();
            if (in != null) {
                byte[] buf = new byte[8192];
                int n;
                while ((n = in.read(buf)) > 0) bo.write(buf, 0, n);
            }
            data = bo.toByteArray();
            ct = c.getContentType() == null ? "application/json" : c.getContentType().split(";")[0];
            netFail = 0;
            if (st == 401) {
                runOnUiThread(new Runnable() {
                    public void run() { showLogin("Zugangscode falsch oder abgelaufen."); }
                });
            }
        } catch (Exception e) {
            noConnection();
        }
        final String js = "window.__ipmDone(" + id + "," + st + ",'" + ct.replace("'", "") + "','" + Base64.encodeToString(data, Base64.NO_WRAP) + "')";
        runOnUiThread(new Runnable() {
            public void run() { web.evaluateJavascript(js, null); }
        });
    }

    private void noConnection() {
        if (++netFail >= 2) {
            runOnUiThread(new Runnable() {
                public void run() {
                    if (login.getVisibility() != View.VISIBLE) errorView.setVisibility(View.VISIBLE);
                }
            });
        }
    }

    @Override
    public void onBackPressed() {
        if (login.getVisibility() == View.VISIBLE && !prefs.getString("code", "").isEmpty()) {
            login.setVisibility(View.GONE);
            connect();
        } else if (web.canGoBack()) {
            web.goBack();
        } else {
            super.onBackPressed();
        }
    }
}
