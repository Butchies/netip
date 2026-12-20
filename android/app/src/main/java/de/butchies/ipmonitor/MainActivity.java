package de.butchies.ipmonitor;

import android.app.Activity;
import android.app.AlertDialog;
import android.content.SharedPreferences;
import android.graphics.Color;
import android.os.Bundle;
import android.text.InputType;
import android.view.Gravity;
import android.view.View;
import android.webkit.CookieManager;
import android.webkit.WebResourceError;
import android.webkit.WebResourceRequest;
import android.webkit.WebSettings;
import android.webkit.WebView;
import android.webkit.WebViewClient;
import android.widget.EditText;
import android.widget.FrameLayout;
import android.widget.TextView;

public class MainActivity extends Activity {
    private static final String DEFAULT_URL = "http://ipmonitor.duckdns.org:8766/";
    private WebView web;
    private SharedPreferences prefs;

    @Override
    protected void onCreate(Bundle b) {
        super.onCreate(b);
        prefs = getSharedPreferences("ipm", MODE_PRIVATE);
        FrameLayout root = new FrameLayout(this);
        root.setBackgroundColor(Color.parseColor("#F3F7FD"));
        web = new WebView(this);
        WebSettings s = web.getSettings();
        s.setJavaScriptEnabled(true);
        s.setDomStorageEnabled(true);
        CookieManager.getInstance().setAcceptCookie(true);
        CookieManager.getInstance().setAcceptThirdPartyCookies(web, true);
        web.setWebViewClient(new WebViewClient() {
            @Override
            public void onReceivedError(WebView v, WebResourceRequest r, WebResourceError e) {
                if (r.isForMainFrame()) {
                    v.loadData("<html><body style='font-family:sans-serif;padding:30px;background:#F3F7FD;color:#0F1F3D'>"
                            + "<h2>Keine Verbindung</h2><p>Der IP Monitor ist unter<br><b>" + current()
                            + "</b><br>nicht erreichbar.</p><p>Prüfe Netz und Adresse (Zahnrad oben rechts).</p>"
                            + "<p><a href='" + current() + "'>Neu laden</a></p></body></html>", "text/html; charset=utf-8", "UTF-8");
                }
            }
        });
        root.addView(web, new FrameLayout.LayoutParams(-1, -1));
        TextView gear = new TextView(this);
        gear.setText("\u2699");
        gear.setTextSize(22);
        gear.setTextColor(Color.parseColor("#2F6BFF"));
        gear.setBackgroundColor(Color.parseColor("#CCFFFFFF"));
        gear.setPadding(24, 8, 24, 8);
        FrameLayout.LayoutParams lp = new FrameLayout.LayoutParams(-2, -2, Gravity.TOP | Gravity.END);
        lp.setMargins(0, 40, 12, 0);
        root.addView(gear, lp);
        gear.setOnClickListener(new View.OnClickListener() {
            public void onClick(View v) { askUrl(); }
        });
        setContentView(root);
        if (prefs.getString("url", "").isEmpty()) askUrl(); else web.loadUrl(current());
    }

    private String current() { return prefs.getString("url", DEFAULT_URL); }

    private void askUrl() {
        final EditText in = new EditText(this);
        in.setInputType(InputType.TYPE_TEXT_VARIATION_URI);
        in.setText(current());
        new AlertDialog.Builder(this)
                .setTitle("Adresse des IP Monitors")
                .setMessage("z. B. http://192.168.178.25:8766/ (zu Hause) oder http://ipmonitor.duckdns.org:8766/ (unterwegs)")
                .setView(in)
                .setPositiveButton("Speichern", new android.content.DialogInterface.OnClickListener() {
                    public void onClick(android.content.DialogInterface d, int w) {
                        String u = in.getText().toString().trim();
                        if (!u.startsWith("http")) u = "http://" + u;
                        prefs.edit().putString("url", u).apply();
                        web.loadUrl(u);
                    }
                })
                .setNegativeButton("Abbrechen", null)
                .show();
    }

    @Override
    public void onBackPressed() {
        if (web.canGoBack()) web.goBack(); else super.onBackPressed();
    }
}
