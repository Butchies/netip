#!/usr/bin/env python3
"""IP Monitor - Webviewer
Ueberwacht beliebig viele IP-Adressen: EIN / AUS, Antwortzeit, Verfuegbarkeit in %,
mit dauerhaftem Protokoll (CSV) jedes Wechsels. Geraete auslesen und Netz durchsuchen
sind eingebaut (geraet_auslesen.py muss im selben Ordner liegen).
Start: python ip_monitor.py   (oder die gebaute IP-Monitor.exe)
"""
import concurrent.futures as cf
import csv
import io
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import geraet_auslesen as ga

HOST, PORT = "127.0.0.1", 8766
DATA_DIR = os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"),
                        "IP-Monitor" if os.environ.get("APPDATA") else ".ip-monitor")
os.makedirs(DATA_DIR, exist_ok=True)
CFG = os.path.join(DATA_DIR, "geraete.json")
LOGF = os.path.join(DATA_DIR, "protokoll.csv")

LOCK = threading.Lock()
cfg = {"interval": 10, "fails": 2, "devices": []}   # devices: {ip,name}
state = {}      # ip -> dict
log = []        # neueste zuletzt
STOP = threading.Event()
SERVER = None


def fmt(ts):
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(ts))


def load():
    global log
    try:
        with open(CFG, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    try:
        with open(LOGF, newline="", encoding="utf-8") as f:
            log = list(csv.reader(f, delimiter=";"))[-3000:]
    except Exception:
        log = []


def save_cfg():
    with open(CFG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1, ensure_ascii=False)


def add_log(ip, name, event, note=""):
    row = [fmt(time.time()), ip, name, event, note]
    log.append(row)
    del log[:-3000]
    try:
        with open(LOGF, "a", newline="", encoding="utf-8") as f:
            csv.writer(f, delimiter=";").writerow(row)
    except Exception:
        pass


def ping_once(ip):
    if ga.IS_WIN:
        out = ga.run(["ping", "-n", "1", "-w", "800", ip], 4)
    else:
        out = ga.run(["ping", "-c", "1", "-W", "1", ip], 4)
    if not re.search(r"ttl[=:]\d+", out, re.I):
        return None
    m = re.search(r"(?:Zeit|time)([=<])\s*([\d.,]+)\s*ms", out, re.I)
    return float(m.group(2).replace(",", ".")) if m else 1.0


def check(ip):
    ms = ping_once(ip)
    if ms is not None:
        return True, ms
    for p in (80, 443, 22, 445, 135, 8080, 53, 139):   # Geraete die Ping sperren
        t0 = time.time()
        try:
            socket.create_connection((ip, p), timeout=0.5).close()
            return True, round((time.time() - t0) * 1000, 1)
        except ConnectionRefusedError:
            return True, round((time.time() - t0) * 1000, 1)
        except Exception:
            pass
    return False, None


def device_name(d):
    return d.get("name") or ip_name_cache.get(d["ip"]) or ""


ip_name_cache = {}


def run_check(d):
    ip = d["ip"]
    up, ms = check(ip)
    now = time.time()
    with LOCK:
        s = state.setdefault(ip, {"status": None, "since": now, "ms": None, "fails": 0,
                                  "checks": 0, "okc": 0, "last": 0})
        s["checks"] += 1
        s["last"] = now
        if up:
            s["okc"] += 1
            s["fails"] = 0
            s["ms"] = ms
            if s["status"] != "EIN":
                first = s["status"] is None
                dur = "" if first else "war aus seit " + dur_txt(now - s["since"])
                s["status"], s["since"] = "EIN", now
                add_log(ip, device_name(d), "EIN", "Start der Überwachung" if first else dur)
        else:
            s["fails"] += 1
            s["ms"] = None
            if s["status"] != "AUS" and (s["fails"] >= cfg["fails"] or s["status"] is None):
                first = s["status"] is None
                dur = "" if first else "war ein seit " + dur_txt(now - s["since"])
                s["status"], s["since"] = "AUS", now
                add_log(ip, device_name(d), "AUS", "Start der Überwachung" if first else dur)
    if ip not in ip_name_cache:
        try:
            ip_name_cache[ip] = (ga.get_hostname(ip) or "").split(".")[0]
        except Exception:
            ip_name_cache[ip] = ""


def dur_txt(sec):
    sec = int(sec)
    d, r = divmod(sec, 86400)
    h, r = divmod(r, 3600)
    m, s = divmod(r, 60)
    if d:
        return f"{d}d {h}h {m}m"
    if h:
        return f"{h}h {m}m {s}s"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"


def monitor_loop():
    ex = cf.ThreadPoolExecutor(40)
    while not STOP.is_set():
        t0 = time.time()
        with LOCK:
            devs = list(cfg["devices"])
        list(ex.map(run_check, devs))
        STOP.wait(max(1, cfg["interval"] - (time.time() - t0)))


def snapshot():
    now = time.time()
    with LOCK:
        devs = []
        for d in cfg["devices"]:
            s = state.get(d["ip"], {})
            devs.append({
                "ip": d["ip"], "name": d.get("name", ""), "auto": ip_name_cache.get(d["ip"], ""),
                "status": s.get("status"), "dauer": dur_txt(now - s["since"]) if s.get("since") and s.get("status") else "",
                "ms": s.get("ms"),
                "verf": round(100 * s["okc"] / s["checks"], 1) if s.get("checks") else None,
            })
        return {"devices": devs, "log": log[-300:][::-1], "interval": cfg["interval"],
                "fails": cfg["fails"], "pfad": DATA_DIR}


def expand_ips(text):
    """Mehrere IPs: getrennt durch Komma/Leerzeichen/Zeilen, Bereiche 192.168.1.10-20,
    oder Netze 192.168.1.0/28."""
    out = []
    for tok in re.split(r"[\s,;]+", text.strip()):
        if not tok:
            continue
        m = re.fullmatch(r"(\d+\.\d+\.\d+\.)(\d+)-(\d+)", tok)
        if m:
            a, b = int(m.group(2)), int(m.group(3))
            out += [m.group(1) + str(i) for i in range(a, b + 1)]
        elif "/" in tok:
            out += [str(h) for h in ipaddress.ip_network(tok, strict=False).hosts()]
        else:
            out.append(tok)
    ips = [str(ipaddress.ip_address(x)) for x in out]
    if len(ips) > 1024:
        raise ValueError("Zu viele Adressen (max. 1024)")
    return list(dict.fromkeys(ips))


def add_device(text, name=""):
    ips = expand_ips(text)
    with LOCK:
        have = {d["ip"] for d in cfg["devices"]}
        for ip in ips:
            if ip not in have:
                cfg["devices"].append({"ip": ip, "name": name.strip()[:60] if len(ips) == 1 else ""})
        save_cfg()


HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>IP Monitor</title>
<style>
:root{--bg:#0f141b;--card:#18212c;--ac:#3d8bff;--tx:#e6edf5;--mu:#8393a8;--ok:#31d27c;--bad:#ff5d5d}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:14px system-ui,Segoe UI,sans-serif}
header{display:flex;align-items:center;gap:14px;padding:14px 22px;border-bottom:1px solid #243142}
header h1{font-size:19px;margin:0;flex:1}.pill{padding:4px 12px;border-radius:99px;font-weight:600}
main{max-width:1100px;margin:0 auto;padding:18px}
.card{background:var(--card);border-radius:10px;padding:14px;margin-bottom:16px}
input,select{background:#0d1218;border:1px solid #2b3a4e;color:var(--tx);padding:8px 10px;border-radius:7px;font-size:14px}
button{background:var(--ac);color:#fff;border:0;padding:8px 14px;border-radius:7px;cursor:pointer;font-size:14px}
button.s{background:#2b3a4e}button.r{background:#7a2b2b}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:7px 8px;border-bottom:1px solid #243142}
th{color:var(--mu);font-weight:500}.ok{color:var(--ok)}.bad{color:var(--bad)}.mu{color:var(--mu)}
.dot{display:inline-block;width:12px;height:12px;border-radius:50%;margin-right:8px;vertical-align:-1px}
.on{background:var(--ok);box-shadow:0 0 8px var(--ok)}.off{background:var(--bad);box-shadow:0 0 8px var(--bad)}.un{background:#667}
a{color:var(--ac);cursor:pointer}.row{display:flex;gap:8px;flex-wrap:wrap;align-items:center}
pre{white-space:pre-wrap;font-size:12px;background:#0d1218;padding:8px;border-radius:6px}
</style></head><body>
<header><h1>📡 IP Monitor</h1><span id="sum" class="pill"></span>
<label class="mu"><input type="checkbox" id="snd" checked> Signalton</label>
<button class="s" onclick="fetch('/api/shutdown',{method:'POST'}).then(()=>document.body.innerHTML='<p style=padding:30px>Programm beendet.</p>')">Beenden</button></header>
<main>
<div class="card"><div class="row">
<input id="ip" placeholder="IP, mehrere (Komma) oder Bereich 192.168.178.10-30" style="width:330px"><input id="nm" placeholder="Name (optional)" style="width:200px">
<button onclick="add()">Hinzufügen</button>
<button class="s" onclick="sweep()">Netz durchsuchen</button><input id="net" value="192.168.178.0/24" style="width:160px">
<span class="mu" style="margin-left:auto">Prüfung alle</span>
<select id="iv" onchange="setIv()"><option>5</option><option>10</option><option>30</option><option>60</option><option>300</option></select><span class="mu">Sek.</span>
</div></div>
<div id="extra"></div>
<div class="card"><table><thead><tr><th>Status</th><th>IP</th><th>Name</th><th>seit</th><th>Antwort</th><th>Verfügbar</th><th></th></tr></thead><tbody id="dev"></tbody></table></div>
<div class="card"><div class="row"><b>Protokoll</b><span class="mu" id="pf"></span>
<a style="margin-left:auto" href="/api/log.csv">als CSV laden</a>
<a onclick="if(confirm('Protokoll wirklich leeren?'))post('/api/clearlog')">leeren</a></div>
<table><thead><tr><th>Zeit</th><th>IP</th><th>Name</th><th>Ereignis</th><th>Hinweis</th></tr></thead><tbody id="log"></tbody></table></div>
</main>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
async function post(u,b){const r=await fetch(u,{method:'POST',body:JSON.stringify(b||{})});const j=await r.json();if(j.fehler)alert(j.fehler);load();return j}
function add(){post('/api/add',{ip:$('#ip').value,name:$('#nm').value}).then(()=>{$('#ip').value='';$('#nm').value=''})}
function setIv(){post('/api/interval',{sec:+$('#iv').value})}
function beep(up){if(!$('#snd').checked)return;try{const a=new AudioContext(),o=a.createOscillator(),g=a.createGain();o.connect(g);g.connect(a.destination);o.frequency.value=up?880:300;g.gain.value=.15;o.start();o.stop(a.currentTime+.35)}catch(e){}}
let prev={};
async function load(){
 const d=await (await fetch('/api/state')).json();
 let off=0,on=0;
 $('#dev').innerHTML=d.devices.map(x=>{
  if(x.status==='EIN')on++;if(x.status==='AUS')off++;
  if(prev[x.ip]&&prev[x.ip]!==x.status&&x.status)beep(x.status==='EIN');prev[x.ip]=x.status;
  const c=x.status==='EIN'?'on':x.status==='AUS'?'off':'un';
  return `<tr><td><span class="dot ${c}"></span><b class="${x.status==='EIN'?'ok':x.status==='AUS'?'bad':'mu'}">${x.status||'…'}</b></td>
  <td>${esc(x.ip)}</td><td>${esc(x.name||x.auto)}</td><td class="mu">${esc(x.dauer)}</td>
  <td>${x.ms!=null?x.ms+' ms':'—'}</td><td>${x.verf!=null?x.verf+' %':'—'}</td>
  <td><a onclick="info('${x.ip}')">auslesen</a> &nbsp; <a onclick="ren('${x.ip}','${esc(x.name)}')">umbenennen</a> &nbsp; <a class="bad" onclick="post('/api/remove',{ip:'${x.ip}'})">entfernen</a></td></tr>`}).join('')||'<tr><td colspan=7 class="mu">Noch keine IP – oben hinzufügen oder Netz durchsuchen.</td></tr>';
 $('#sum').textContent=on+' EIN · '+off+' AUS';$('#sum').style.background=off?'#5a2222':'#1d4a33';
 document.title=(off?'('+off+' AUS) ':'')+'IP Monitor';
 $('#log').innerHTML=d.log.map(r=>`<tr><td class="mu">${esc(r[0])}</td><td>${esc(r[1])}</td><td>${esc(r[2])}</td><td><b class="${r[3]==='EIN'?'ok':'bad'}">${esc(r[3])}</b></td><td class="mu">${esc(r[4])}</td></tr>`).join('');
 $('#pf').textContent='gespeichert in '+d.pfad;
 if(document.activeElement!==$('#iv'))$('#iv').value=d.interval;
}
function ren(ip,n){const v=prompt('Name für '+ip,n);if(v!==null)post('/api/rename',{ip,name:v})}
async function info(ip){$('#extra').innerHTML='<div class="card">Lese '+ip+' aus …</div>';
 const d=await (await fetch('/api/scan?ip='+ip)).json();
 if(d.fehler){$('#extra').innerHTML='<div class="card bad">'+esc(d.fehler)+'</div>';return}
 $('#extra').innerHTML=`<div class="card"><div class="row"><b>${esc(d.ip)}</b><a style="margin-left:auto" onclick="$('#extra').innerHTML=''">schließen</a></div>
 <p>${esc(d.hostname||'kein Hostname')} · MAC ${esc(d.mac||'unbekannt')} ${esc(d.hersteller||'')} · ${esc(d.os_tipp||'')} ${d.ttl?'(TTL '+d.ttl+')':''}</p>
 <p><b>${esc((d.typ_tipp||[]).join(', '))}</b></p>
 <p class="mu">${esc((d.server||[]).join(' | '))} ${esc((d.mdns||[]).join(', '))} ${esc((d.netbios||[]).join(', '))}</p>
 ${[d.snmp].concat(d.upnp||[]).filter(x=>x).map(o=>'<p>'+Object.entries(o).map(([k,v])=>'<span class="mu">'+esc(k)+':</span> '+esc(v)).join('<br>')+'</p>').join('')}
 <table>${d.ports.map(p=>`<tr><td style="width:120px">${p.port} <span class="mu">${esc(p.dienst)}</span></td><td>${esc(p.titel||'')} ${p.zertifikat&&p.zertifikat.subject?'<span class="mu">'+esc(p.zertifikat.subject)+'</span>':''}</td></tr>`).join('')||'<tr><td class="mu">keine offenen Ports gefunden</td></tr>'}</table></div>`}
async function sweep(){$('#extra').innerHTML='<div class="card">Durchsuche '+esc($('#net').value)+' …</div>';
 const j=await (await fetch('/api/sweep?net='+encodeURIComponent($('#net').value))).json();
 if(j.fehler){$('#extra').innerHTML='<div class="card bad">'+esc(j.fehler)+'</div>';return}
 window._f=j.geraete;
 $('#extra').innerHTML=`<div class="card"><div class="row"><b>${j.geraete.length} Geräte gefunden</b><button onclick="addAll()">Alle überwachen</button><a style="margin-left:auto" onclick="$('#extra').innerHTML=''">schließen</a></div>
 <table>${j.geraete.map(g=>`<tr><td>${esc(g.ip)}</td><td>${esc(g.hostname||'')}</td><td class="mu">${esc(g.mac||'')}</td><td><a onclick="post('/api/add',{ip:'${g.ip}',name:''})">überwachen</a></td></tr>`).join('')}</table></div>`}
async function addAll(){for(const g of window._f)await fetch('/api/add',{method:'POST',body:JSON.stringify({ip:g.ip,name:g.hostname?g.hostname.split('.')[0]:''})});load();$('#extra').innerHTML=''}
load();setInterval(load,3000);
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(n) or b"{}")
        except Exception:
            return {}

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/":
                return self.send(200, HTML, "text/html; charset=utf-8")
            if u.path == "/api/state":
                return self.send(200, json.dumps(snapshot()))
            if u.path == "/api/log.csv":
                buf = io.StringIO()
                w = csv.writer(buf, delimiter=";")
                w.writerow(["Zeit", "IP", "Name", "Ereignis", "Hinweis"])
                w.writerows(log)
                return self.send(200, "\ufeff" + buf.getvalue(), "text/csv; charset=utf-8",
                                {"Content-Disposition": "attachment; filename=ip-monitor-protokoll.csv"})
            if u.path == "/api/scan":
                ip = str(ipaddress.ip_address(q.get("ip", [""])[0].strip()))
                return self.send(200, json.dumps(ga.scan_device(ip)))
            if u.path == "/api/sweep":
                net = q.get("net", [""])[0].strip()
                return self.send(200, json.dumps({"geraete": ga.sweep(net)}))
            self.send(404, "{}")
        except Exception as e:
            self.send(200, json.dumps({"fehler": f"Fehler: {e}"}))

    def do_POST(self):
        u = urlparse(self.path)
        b = self.body()
        try:
            if u.path == "/api/add":
                add_device(b.get("ip", ""), b.get("name", ""))
            elif u.path == "/api/remove":
                with LOCK:
                    cfg["devices"] = [d for d in cfg["devices"] if d["ip"] != b.get("ip")]
                    state.pop(b.get("ip"), None)
                    save_cfg()
            elif u.path == "/api/rename":
                with LOCK:
                    for d in cfg["devices"]:
                        if d["ip"] == b.get("ip"):
                            d["name"] = str(b.get("name", ""))[:60]
                    save_cfg()
            elif u.path == "/api/interval":
                with LOCK:
                    cfg["interval"] = max(3, min(3600, int(b.get("sec", 10))))
                    save_cfg()
            elif u.path == "/api/clearlog":
                with LOCK:
                    log.clear()
                    open(LOGF, "w").close()
            elif u.path == "/api/shutdown":
                self.send(200, "{}")
                threading.Thread(target=lambda: (STOP.set(), SERVER.shutdown()), daemon=True).start()
                return
            self.send(200, "{}")
        except ValueError:
            self.send(200, json.dumps({"fehler": "Ungültige IP-Adresse"}))
        except Exception as e:
            self.send(200, json.dumps({"fehler": str(e)}))


def main():
    global SERVER
    load()
    url = f"http://{HOST}:{PORT}/"
    try:
        SERVER = ThreadingHTTPServer((HOST, PORT), H)
    except OSError:                       # laeuft schon -> nur Browser oeffnen
        webbrowser.open(url)
        return
    threading.Thread(target=monitor_loop, daemon=True).start()
    if "--no-browser" not in sys.argv:
        threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        SERVER.serve_forever()
    except KeyboardInterrupt:
        pass


if __name__ == "__main__":
    main()
