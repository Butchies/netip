package de.butchies.ipmonitor;

import android.app.Activity;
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
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.TextView;

/** IP Monitor fuers Handy: eigene Oberflaeche (Start, Anmeldung, Fehlerseite), alle Daten kommen vom Server. */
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
    private FunkScanner scanner;
    private CheckBox scanBox;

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

        if (prefs.getString("code", "").isEmpty()) {
            showLogin("");
            hideSplashLater(900);
        } else {
            connect();
            hideSplashLater(1400);
        }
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
        CookieManager.getInstance().setAcceptCookie(true);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public void onPageFinished(WebView v, String url) {
                if (pageOk) v.setVisibility(View.VISIBLE);
            }

            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) {
                    pageOk = false;
                    v.setVisibility(View.INVISIBLE);
                    errorView.setVisibility(View.VISIBLE);
                }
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
        scanBox = new CheckBox(this);
        scanBox.setText("Dieses Handy sucht WLAN/Bluetooth mit (nur bei offener App, aus = Standard)");
        scanBox.setTextColor(INK);
        scanBox.setTextSize(14);
        scanBox.setPadding(0, dp(12), 0, dp(4));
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
        l.addView(scanBox);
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
        scanBox.setChecked(prefs.getBoolean("scan", false));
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
        prefs.edit().putBoolean("scan", scanBox.isChecked()).putBoolean("asked", false).putString("url_" + mode, u).putString("mode", mode).putString("url", u).putString("code", c).apply();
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
        web.loadUrl(u);
        startScanner();
    }

    private void startScanner() {
        if (scanner != null) scanner.stop();
        String c = prefs.getString("code", "");
        if (c.isEmpty() || !prefs.getBoolean("scan", false)) return;
        java.util.ArrayList<String> need = new java.util.ArrayList<String>();
        need.add(android.Manifest.permission.ACCESS_FINE_LOCATION);
        if (android.os.Build.VERSION.SDK_INT >= 31) need.add("android.permission.BLUETOOTH_SCAN");
        if (android.os.Build.VERSION.SDK_INT >= 33) need.add("android.permission.NEARBY_WIFI_DEVICES");
        java.util.ArrayList<String> miss = new java.util.ArrayList<String>();
        for (String p : need) if (checkSelfPermission(p) != android.content.pm.PackageManager.PERMISSION_GRANTED) miss.add(p);
        if (!miss.isEmpty() && !prefs.getBoolean("asked", false)) {
            prefs.edit().putBoolean("asked", true).apply();
            requestPermissions(miss.toArray(new String[0]), 7);
        }
        scanner = new FunkScanner(this, prefs.getString("url", HOME_URL), c);
        scanner.start();
    }

    @Override
    public void onRequestPermissionsResult(int code, String[] perms, int[] res) {
        super.onRequestPermissionsResult(code, perms, res);
        startScanner();
    }

    @Override
    protected void onResume() {
        super.onResume();
        startScanner();
    }

    @Override
    protected void onPause() {
        super.onPause();
        if (scanner != null) scanner.stop();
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
