# -*- coding: utf-8 -*-
"""Schreibt die Oberflaechen (Start, Hauptseite, Wohnung) als Dateien fuer die Handy-App (android/app/src/main/assets).
Die App liefert sie selbst aus; nur /api/... geht an den NAS-Server."""
import json
import os
import sys

root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, root)
import monitor_core as core

out = os.path.join(root, "android", "app", "src", "main", "assets")
os.makedirs(out, exist_ok=True)
SHIM = r"""<script>(function(){if(!window.IPMApp||!IPMApp.req)return;var P={},n=0,of=window.fetch;
window.__ipmDone=function(id,st,ct,b64){var p=P[id];if(!p)return;delete P[id];try{var bin=atob(b64),u=new Uint8Array(bin.length);for(var i=0;i<bin.length;i++)u[i]=bin.charCodeAt(i);p[0](new Response(u,{status:st,headers:{'Content-Type':ct}}))}catch(e){p[1](e)}};
window.fetch=function(u,o){o=o||{};var url=typeof u==='string'?u:(u&&u.url)||'';var path=url.indexOf(location.origin)===0?url.slice(location.origin.length):url;
if(path.indexOf('/api/')===0){return new Promise(function(res,rej){var id=++n;P[id]=[res,rej];IPMApp.req(id,(o.method||'GET').toUpperCase(),path,typeof o.body==='string'?o.body:'')})}
return of.apply(this,arguments)}})();</script>"""
pages = {"index.html": core.HTML, "m.html": core.MOBILE_HTML, "wecken.html": core.WECKEN_HTML, "pcsteuerung.html": core.PCSTEUERUNG_HTML,
         "wohnung.html": core.WOHNUNG_HTML.replace("__VORLAGEN__", json.dumps(core.WOHN_VORLAGEN, ensure_ascii=False))}
for name, html in pages.items():
    assert "<head>" in html, name
    html = html.replace("<head>", "<head>" + SHIM, 1)
    with open(os.path.join(out, name), "w", encoding="utf-8") as f:
        f.write(html)
with open(os.path.join(out, "shim.html"), "w", encoding="utf-8") as f:
    f.write(SHIM)
with open(os.path.join(out, "icon.png"), "wb") as f:
    f.write(core.ICON_PNG)
print("Assets geschrieben:", sorted(os.listdir(out)))
