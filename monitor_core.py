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
import hmac
import ssl
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import funk as funkmod
import geraet_auslesen as ga

VERSION = "2.1.0"
HOST, PORT = "127.0.0.1", 8766
TOKEN = ""                      # leer = kein Passwortschutz (nur fuer lokalen Betrieb gedacht)
DATA_DIR = os.environ.get("IPM_DATA") or os.path.join(os.environ.get("APPDATA") or os.path.expanduser("~"),
                        "IP-Monitor" if os.environ.get("APPDATA") else ".ip-monitor")
os.makedirs(DATA_DIR, exist_ok=True)
CFG = os.path.join(DATA_DIR, "geraete.json")
LOGF = os.path.join(DATA_DIR, "protokoll.csv")

LOCK = threading.Lock()
cfg = {"interval": 10, "fails": 2, "devices": []}   # devices: {ip,name,prio,ton_online,ton_offline,meldung}
# Prioritaetsstufen: Ton bei online/offline (Ton-ID, leer = kein Ton), Meldung, Wiederholen (Sek., 0 = nie)
DEFAULT_PRIO = {
    "hoch":    {"online": "g_online", "offline": "g_alarm",   "meldung": True,  "wiederholen": 30},
    "normal":  {"online": "g_sanft",  "offline": "g_offline", "meldung": True,  "wiederholen": 0},
    "niedrig": {"online": "",         "offline": "g_doppel",  "meldung": False, "wiederholen": 0},
    "aus":     {"online": "",         "offline": "",          "meldung": False, "wiederholen": 0},
}
DEFAULT_SOUND = {"master": True, "start": "g_start", "neu": "g_neu", "scan": ""}
DEFAULT_NTFY = {"server": "https://ntfy.sh", "topic": ""}


def settings():
    pr = {k: {**v, **(cfg.get("prio", {}).get(k, {}) if isinstance(cfg.get("prio"), dict) else {})} for k, v in DEFAULT_PRIO.items()}
    return {"interval": cfg["interval"], "fails": cfg["fails"], "router": cfg.get("router", ""),
            "discover": int(cfg.get("discover", 300)), "auto_erfassen": bool(cfg.get("auto_erfassen", True)), "prio": pr,
            "sound": {**DEFAULT_SOUND, **(cfg.get("sound") or {})},
            "ntfy": {**DEFAULT_NTFY, **(cfg.get("ntfy") or {})}, "version": VERSION, "host": socket.gethostname()}


def alert_for(d):
    """Welche Toene/Meldung gelten fuer dieses Geraet (Prioritaetsstufe + Einzel-Einstellungen)."""
    prio = d.get("prio", "normal")
    if prio not in DEFAULT_PRIO:
        prio = "normal"
    pre = settings()["prio"][prio]
    if prio == "aus":
        return {"prio": prio, "online": "", "offline": "", "meldung": False, "wiederholen": 0}

    def snd(k):
        v = d.get("ton_" + k, "std")
        return pre[k] if v in ("std", None, "") else ("" if v == "kein" else str(v))

    m = d.get("meldung", "std")
    return {"prio": prio, "online": snd("online"), "offline": snd("offline"),
            "meldung": m == "ja",           # Info nur, wenn fuer dieses Geraet ausdruecklich gewaehlt
            "wiederholen": int(pre.get("wiederholen", 0))}


def info_on(d):
    """True, wenn fuer dieses Geraet die Info (Meldung/Push/Blinken) ausdruecklich eingeschaltet ist."""
    return bool(d) and d.get("meldung") == "ja" and d.get("prio", "normal") != "aus"


def ssl_ctx():
    """HTTPS-Pruefung bleibt an; auf NAS-Geraeten liegt das Zertifikatspaket nicht am Standardort."""
    import ssl
    for p in ("/etc/ssl/certs/ca-certificates.crt", "/etc/ssl/cert.pem", "/etc/pki/tls/certs/ca-bundle.crt", "/usr/local/modules/python39/ssl/cert.pem"):
        if os.path.isfile(p):
            try:
                return ssl.create_default_context(cafile=p)
            except Exception:
                pass
    return ssl.create_default_context()


def selfupdate():
    """Neue Programmdateien aus dem letzten GitHub-Release holen und ersetzen (nur *.py im app-Ordner)."""
    import io
    import tarfile
    url = "https://github.com/Butchies/netip/releases/latest/download/ipmonitor-nas-ordner.tar.gz"
    data = urllib.request.urlopen(url, timeout=90, context=ssl_ctx()).read()
    base = os.path.dirname(os.path.abspath(__file__))
    pre, n, neu = "ipmonitor/app/", 0, {}
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        for m in tf.getmembers():
            nm = m.name
            if m.isfile() and nm.startswith(pre) and nm.endswith(".py") and "/" not in nm[len(pre):] and m.size < 3000000:
                body = tf.extractfile(m).read()
                compile(body, nm, "exec")                  # kaputte Dateien nie uebernehmen
                neu[os.path.basename(nm)] = body
    if "monitor_core.py" not in neu:
        raise RuntimeError("Paket unvollstaendig")
    for fn, body in neu.items():
        tmp = os.path.join(base, fn + ".neu")
        with open(tmp, "wb") as f:
            f.write(body)
        os.replace(tmp, os.path.join(base, fn))
        n += 1
    return n


def restart_self():
    time.sleep(1.5)
    try:
        os.execv(sys.executable, [sys.executable] + sys.argv)
    except Exception:
        os._exit(3)



def push_event(title, text, prio, tags="bell"):
    """Handy-Push ueber ntfy (optional, nur wenn ein Thema eingetragen ist)."""
    n = settings()["ntfy"]
    if not n["topic"].strip():
        return
    try:
        body = json.dumps({"topic": n["topic"].strip(), "title": title, "message": text,
                           "priority": {"hoch": 5, "normal": 3, "niedrig": 2}.get(prio, 3),
                           "tags": [t for t in tags.split(",") if t]}).encode("utf-8")
        req = urllib.request.Request(n["server"].rstrip("/") + "/", data=body,
                                     headers={"Content-Type": "application/json"}, method="POST")
        urllib.request.urlopen(req, timeout=8, context=ssl_ctx()).read()
    except Exception:
        pass
state = {}      # ip -> dict
log = []        # neueste zuletzt
STOP = threading.Event()
SERVER = None


def fmt(ts):
    return time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(ts))


def load():
    global log
    load_hist()
    load_reg()
    load_vendors()
    try:
        with open(CFG, encoding="utf-8") as f:
            cfg.update(json.load(f))
    except Exception:
        pass
    try:
        with open(LOGF, newline="", encoding="utf-8") as f:
            log = list(csv.reader(f, delimiter=";"))[-300000:]
    except Exception:
        log = []


def save_cfg():
    with open(CFG, "w", encoding="utf-8") as f:
        json.dump(cfg, f, indent=1, ensure_ascii=False)


def add_log(ip, name, event, note=""):
    row = [fmt(time.time()), ip, name, event, note]
    if note != "Start der Überwachung" and event in ("AUS", "EIN", "NEU"):
        d = next((x for x in cfg["devices"] if x["ip"] == ip), None)
        al = alert_for(d) if d else {"prio": "normal", "meldung": event == "NEU"}
        wer = (name or "(ohne Namen)") + " (" + ip + ")"
        if al["meldung"] and (event != "EIN" or note.startswith("war aus")):
            titel = {"AUS": "Gerät offline", "EIN": "Gerät wieder online", "NEU": "Neues Gerät im Netz"}[event]
            if note.startswith("Wieder aufgetaucht"):
                titel = "Gerät wieder neu da (war schon mal vorhanden)"
            threading.Thread(target=push_event, daemon=True, args=(
                titel, wer, al["prio"], {"AUS": "red_circle", "EIN": "green_circle", "NEU": "new"}[event])).start()
    log.append(row)
    del log[:-300000]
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
        rec_check(ip, up, ms)
        s = state.setdefault(ip, {"status": None, "since": now, "ms": None, "fails": 0,
                                  "checks": 0, "okc": 0, "last": 0, "hist": []})
        st = STAT.setdefault(ip, {"on_ts": 0, "off_ts": 0, "on_dur": 0, "off_dur": 0, "tot_on": 0, "tot_off": 0})
        prev_on = st.get("on_ts", 0)
        if s["status"] is None and st.get("st") in ("EIN", "AUS") and st.get("since"):
            s["status"], s["since"] = st["st"], st["since"]      # nach Neustart: Phase weiterzaehlen, nicht bei 0 anfangen
        dt = min(now - s["last"], 3 * cfg["interval"]) if s["last"] else 0
        s["checks"] += 1
        s["last"] = now
        if up:
            st["on_ts"] = now
            st["tot_on"] += dt
        else:
            st["off_ts"] = now
            st["tot_off"] += dt
        s["hist"] = (s["hist"] + [round(ms) if up and ms else 0])[-12:]
        if up:
            s["okc"] += 1
            s["fails"] = 0
            s["ms"] = ms
            if s["status"] != "EIN":
                first = s["status"] is None
                dur = "" if first else "war aus seit " + dur_txt(now - s["since"])
                if not first:
                    st["off_dur"] = now - s["since"]
                s["status"], s["since"] = "EIN", now
                s["blink"] = (not first) and info_on(d)     # blinkt (nur bei gewaehlter Info), bis es bestaetigt wird
                add_log(ip, device_name(d), "EIN", "Start der Überwachung" if first else dur)
        else:
            s["fails"] += 1
            s["ms"] = None
            if s["status"] != "AUS" and (s["fails"] >= cfg["fails"] or s["status"] is None):
                first = s["status"] is None
                dur = "" if first else "war ein seit " + dur_txt(now - s["since"])
                if not first:
                    st["on_dur"] = now - s["since"]
                s["status"], s["since"] = "AUS", now
                if first and prev_on:
                    s["since"] = prev_on                          # offline ab dem Moment, in dem es zuletzt antwortete
                s["blink"] = (not first) and info_on(d)
                add_log(ip, device_name(d), "AUS", "Start der Überwachung" if first else dur)
    with LOCK:
        if s.get("status"):
            st["st"], st["since"] = s["status"], s["since"]
    if ip not in ip_name_cache:
        try:
            host = (ga.get_hostname(ip) or "").split(".")[0]
            mac = ga.get_mac(ip) or ""
            if mac and ga.meaningless_host(host) and mac not in ga._vendor_cache and not int(mac[1], 16) & 2:
                ga.mac_vendor(mac)
            ip_name_cache[ip] = best_name(mac, host)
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
    last_save = time.time()
    while not STOP.is_set():
        t0 = time.time()
        with LOCK:
            devs = list(cfg["devices"])
        list(ex.map(run_check, devs))
        if time.time() - last_save > 120:
            save_hist()
            last_save = time.time()
        STOP.wait(max(1, cfg["interval"] - (time.time() - t0)))
    save_hist()


MON_DE = ["Jan", "Feb", "Mär", "Apr", "Mai", "Jun", "Jul", "Aug", "Sep", "Okt", "Nov", "Dez"]
TAG_DE = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]


def bands(ip, rng):
    """Ein/Aus-Baender aus dem Protokoll: Tag = 24 Std, Woche = 7 Tage, Monat = Tage, Jahr = Monate."""
    import datetime as dt
    now = time.time()
    ev = []
    with LOCK:
        for r in log:
            if len(r) >= 4 and r[1] == ip and r[3] in ("EIN", "AUS"):
                try:
                    ev.append((time.mktime(time.strptime(r[0], "%d.%m.%Y %H:%M:%S")), r[3]))
                except Exception:
                    pass
    ev.sort()
    iv = [(ev[i][0], ev[i + 1][0] if i + 1 < len(ev) else now, ev[i][1]) for i in range(len(ev))]
    first = ev[0][0] if ev else None

    def win(a, b, label):
        end = min(b, now)
        span = float(b - a) or 1.0
        segs, on, off, outs = [], 0.0, 0.0, 0
        if end <= a:
            return {"label": label, "segs": [], "fl": 0, "p": None, "out": 0}
        if first is None or first > a:
            ue = min(end, first) if first else end
            segs.append([0, round((ue - a) / span * 100, 2), "unk"])
        for s0, e0, st in iv:
            x, y = max(s0, a), min(e0, end)
            if y <= x:
                continue
            if st == "AUS":
                segs.append([round((x - a) / span * 100, 2), max(0.25, round((y - x) / span * 100, 2)), "off"])
                off += y - x
                if s0 >= a:
                    outs += 1
            else:
                on += y - x
        p = round(100.0 * on / (on + off), 1) if on + off > 0 else None
        return {"label": label, "segs": segs, "fl": round((end - a) / span * 100, 2) if end < b else None, "p": p, "out": outs}

    today = dt.date.today()
    mid = lambda d: time.mktime(d.timetuple())
    rows = []
    if rng == "tag":
        rows.append(win(mid(today), mid(today + dt.timedelta(days=1)), "Heute"))
    elif rng == "woche":
        for i in range(6, -1, -1):
            d = today - dt.timedelta(days=i)
            rows.append(win(mid(d), mid(d + dt.timedelta(days=1)), TAG_DE[d.weekday()]))
    elif rng == "monat":
        d = today.replace(day=1)
        while d.month == today.month:
            rows.append(win(mid(d), mid(d + dt.timedelta(days=1)), str(d.day) + "."))
            d += dt.timedelta(days=1)
    else:
        for m in range(1, 13):
            a = dt.date(today.year, m, 1)
            b = dt.date(today.year + (m == 12), m % 12 + 1, 1)
            rows.append(win(mid(a), mid(b), MON_DE[m - 1]))
    tot_on = sum(1 for r in rows if r["p"] is not None)
    ps = [r["p"] for r in rows if r["p"] is not None]
    return {"rows": rows, "outs": sum(r["out"] for r in rows),
            "p": round(sum(ps) / len(ps), 1) if ps else None, "seit": fmt(first) if first else ""}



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
                "hist": s.get("hist", []),
                "since": s.get("since"), "stat": STAT.get(d["ip"], {}), "blink": bool(s.get("blink")),
                "prio": d.get("prio", "normal"), "ton_online": d.get("ton_online", "std"),
                "ton_offline": d.get("ton_offline", "std"), "meldung": d.get("meldung", "std"),
                "alert": alert_for(d),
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


# ---------------------------------------------------------------- IP-Bereich scannen (.1 - .254)
def quick_ping(ip):
    if ga.IS_WIN:
        out = ga.run(["ping", "-n", "1", "-w", "600", ip], 4)
    else:
        out = ga.run(["ping", "-c", "1", "-W", "1", ip], 4)
    if not re.search(r"ttl[=:]\d+", out, re.I):
        return None
    t = re.search(r"(?:Zeit|time)([=<])\s*([\d.,]+)\s*ms", out, re.I)
    return float(t.group(2).replace(",", ".")) if t else 1.0


def arp_table():
    """IP -> MAC aus dem ARP-Cache (Geraete antworten auf ARP auch wenn Ping gesperrt ist)."""
    res = {}
    if not ga.IS_WIN and os.path.exists("/proc/net/arp"):
        try:
            for line in open("/proc/net/arp").read().splitlines()[1:]:
                f = line.split()
                if len(f) >= 4 and f[2] == "0x2" and f[3] != "00:00:00:00:00:00":
                    res[f[0]] = f[3].lower()
            return res
        except Exception:
            res = {}
    out = ga.run(["arp", "-a"], 6) if ga.IS_WIN else ga.run(["ip", "neigh"], 4)
    for line in out.splitlines():
        if re.search(r"statisch|static|incomplete|failed", line, re.I):
            continue
        m = re.search(r"(\d+\.\d+\.\d+\.\d+).*?((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})", line, re.I)
        if m:
            mac = m.group(2).lower().replace("-", ":")
            if mac != "ff:ff:ff:ff:ff:ff" and not mac.startswith("01:00:5e"):
                res[m.group(1)] = mac
    return res


VENDORF = os.path.join(DATA_DIR, "hersteller.json")
VQ = {"busy": False}


def load_vendors():
    try:
        with open(VENDORF, encoding="utf-8") as f:
            for k, v in json.load(f).items():
                if v:
                    ga._vendor_cache[k] = v
    except Exception:
        pass


def best_name(mac, host):
    ven = ga._vendor_cache.get(mac, "") if mac else ""
    n = ga.friendly_name(host, ven)
    return n or host or ""


def vendor_worker(macs):
    """Hersteller im Hintergrund nachschlagen (Online-Dienst erlaubt ca. 1 Anfrage/Sekunde) und Namen verbessern."""
    if VQ["busy"]:
        return
    VQ["busy"] = True
    try:
        neu = False
        for mac in macs:
            if STOP.is_set():
                break
            if mac in ga._vendor_cache or int(mac[1], 16) & 2:       # bekannt oder zufaellige (private) MAC
                continue
            if ga.mac_vendor(mac):
                neu = True
            STOP.wait(1.2)
        if neu:
            try:
                with open(VENDORF, "w", encoding="utf-8") as f:
                    json.dump(ga._vendor_cache, f, ensure_ascii=False)
            except Exception:
                pass
            with LOCK:
                for e in REG["devs"].values():
                    if e.get("mac") and ga.meaningless_host(e.get("name", "")):
                        n = best_name(e["mac"], "")
                        if n and not ga.meaningless_host(n):
                            e["name"] = n
                save_reg()
    finally:
        VQ["busy"] = False


def quick_name(ip):
    try:
        return socket.gethostbyaddr(ip)[0].split(".")[0]
    except Exception:
        return ""


def my_ip():
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("192.0.2.1", 9))
        ip = s.getsockname()[0]
        s.close()
        return ip
    except Exception:
        return ""


def _scan_range(prefix):
    if not re.fullmatch(r"(\d{1,3})\.(\d{1,3})\.(\d{1,3})", prefix) or any(int(x) > 255 for x in prefix.split(".")):
        raise ValueError("Bereich wie 192.168.178 angeben")
    t0 = time.time()
    ips = [f"{prefix}.{i}" for i in range(1, 255)]
    with cf.ThreadPoolExecutor(64) as ex:
        pings = dict(zip(ips, ex.map(quick_ping, ips)))
    arp = arp_table()
    me = my_ip()
    occ = [ip for ip in ips if pings[ip] is not None or ip in arp or ip == me]
    names = {}
    ex2 = cf.ThreadPoolExecutor(32)
    futs = {ex2.submit(quick_name, ip): ip for ip in occ}
    done, _ = cf.wait(futs, timeout=4)
    for f in done:
        names[futs[f]] = f.result()
    ex2.shutdown(wait=False, cancel_futures=True)
    with LOCK:
        have = {d["ip"] for d in cfg["devices"]}
    hosts = []
    for ip in ips:
        b = ip in occ
        hosts.append({"ip": ip, "n": int(ip.rsplit(".", 1)[1]), "belegt": b, "ping": pings[ip] is not None, "ms": pings[ip],
                      "mac": arp.get(ip, ""), "name": ("Dieser PC" if ip == me else best_name(arp.get(ip, ""), names.get(ip, ""))) if b else "",
                      "ueberwacht": ip in have})
    threading.Thread(target=vendor_worker, args=([h["mac"] for h in hosts if h["belegt"] and h["mac"]],), daemon=True).start()
    return {"prefix": prefix, "hosts": hosts, "belegt": len(occ), "dauer": round(time.time() - t0, 1), "zeit": fmt(time.time())}


def scan_range(prefix, register=False):
    with SCAN_LOCK:
        res = _scan_range(prefix)
    if register:
        reg_update(res["hosts"])
    return res


# ---------------------------------------------------------------- Neue Geraete (erkannte Geraete im Netz)
KNOWN = os.path.join(DATA_DIR, "bekannt.json")
REG = {"baseline": False, "t0": 0, "devs": {}}   # devs: key(MAC oder IP) -> {key,ip,mac,name,first,last,neu}
SCAN_LOCK = threading.Lock()


def load_reg():
    try:
        with open(KNOWN, encoding="utf-8") as f:
            REG.update(json.load(f))
    except Exception:
        pass


def save_reg():
    try:
        with open(KNOWN, "w", encoding="utf-8") as f:
            json.dump(REG, f, indent=1, ensure_ascii=False)
    except Exception:
        pass


def default_prefix():
    return ".".join(find_gateway().split(".")[:3])


def reg_update(hosts):
    """Der erste Scan ist die Basis (alles bekannt). Was danach neu auftaucht, wird als NEU gemeldet."""
    now = time.time()
    neue = []
    with LOCK:
        erst = not REG["baseline"]
        devs = REG["devs"]
        for h in hosts:
            if not h["belegt"]:
                continue
            key = h["mac"] or h["ip"]
            if h["mac"] and key not in devs and h["ip"] in devs and not devs[h["ip"]].get("mac"):
                e = devs.pop(h["ip"])            # Geraet hatte beim ersten Mal noch keine MAC
                e["key"], e["mac"] = key, h["mac"]
                devs[key] = e
            e = devs.get(key)
            if e is None:
                e = {"key": key, "ip": h["ip"], "mac": h["mac"], "name": h["name"], "first": now, "last": now,
                     "neu": not erst}
                fr = REG.get("frueher", {})
                alt = (fr.get(h["mac"]) if h["mac"] else None) or fr.get(h["ip"])
                if alt and not erst:
                    e["wieder"] = {"name": alt.get("name", ""), "zeit": alt.get("zeit", 0)}
                    if alt.get("name") and (not e["name"] or ga.meaningless_host(e["name"])):
                        e["name"] = alt["name"]
                    for k2 in (alt.get("mac"), alt.get("ip")):
                        fr.pop(k2, None)
                devs[key] = e
                if not erst:
                    neue.append(dict(e))
            else:
                e["ip"], e["last"] = h["ip"], now
                if h["name"] and (not e.get("name") or (ga.meaningless_host(e["name"]) and not ga.meaningless_host(h["name"]))):
                    e["name"] = h["name"]
        if erst:
            REG["baseline"], REG["t0"] = True, now
        save_reg()
    for e in neue:
        if e.get("wieder"):
            add_log(e["ip"], e["name"], "NEU", "Wieder aufgetaucht: war schon mal vorhanden (gelöscht am " + fmt(e["wieder"]["zeit"]) + ")"
                    + (" (MAC " + e["mac"] + ")" if e["mac"] else ""))
        else:
            add_log(e["ip"], e["name"], "NEU", "Neues Gerät im Netz" + (" (MAC " + e["mac"] + ")" if e["mac"] else ""))
        threading.Thread(target=erfasse_neu, args=(e["key"], e["ip"]), daemon=True).start()


def _kurz(x, n=60):
    if isinstance(x, dict):
        x = x.get("name") or x.get("friendly") or x.get("modell") or x.get("model") or next((str(v) for v in x.values() if v), "")
    return str(x)[:n]


def erfasse_neu(key, ip):
    """Neues Geraet: sofort UPnP/mDNS/NetBIOS/Ports auslesen, im Protokoll vermerken und die Ueberwachung starten
    (ohne auf eine Bestaetigung zu warten)."""
    if not cfg.get("auto_erfassen", True):
        return
    try:
        r = ga.scan_device(ip)
    except Exception:
        r = {}
    ports = [str(p.get("port")) for p in r.get("ports", []) if isinstance(p, dict)]
    teile = []
    if r.get("typ_tipp"):
        teile.append("Typ: " + ", ".join(map(str, r["typ_tipp"][:3])))
    if r.get("hersteller"):
        teile.append("Hersteller: " + _kurz(r["hersteller"]))
    for k, t in (("upnp", "UPnP"), ("mdns", "mDNS"), ("netbios", "NetBIOS")):
        v = r.get(k) or []
        if v:
            teile.append(t + ": " + ", ".join(_kurz(x) for x in (v if isinstance(v, list) else [v])[:2]))
    if ports:
        teile.append("Ports: " + ",".join(ports[:12]))
    name = ""
    with LOCK:
        e = REG["devs"].get(key)
        if e is not None:
            e["scan"] = {"zeit": time.time(), "text": " · ".join(teile), "ports": ports,
                         "typ": r.get("typ_tipp") or [], "hersteller": r.get("hersteller") or ""}
            auto = r.get("auto_name") or ""
            if auto and (not e.get("name") or ga.meaningless_host(e["name"])):
                e["name"] = auto
            name = e.get("name", "")
            save_reg()
    add_log(ip, name, "NEU", "Gerät ausgelesen: " + (" · ".join(teile) or "keine Dienste gefunden"))
    with LOCK:
        wieder = bool((REG["devs"].get(key) or {}).get("wieder"))
    if not wieder:
        with LOCK:
            neu = not any(d["ip"] == ip for d in cfg["devices"])
            if neu:
                cfg["devices"].append({"ip": ip, "name": name[:60]})
                save_cfg()
        if neu:
            try:
                run_check({"ip": ip, "name": name})      # Protokoll beginnt sofort: EIN/AUS
            except Exception:
                pass


def neu_list():
    with LOCK:
        have = {d["ip"] for d in cfg["devices"]}
        t0 = REG.get("t0", 0)
        rows = sorted(REG["devs"].values(), key=lambda e: -e["first"])
        return [{"key": e["key"], "ip": e["ip"], "mac": e.get("mac", ""), "name": e.get("name", ""),
                 "zeit": fmt(e["first"]), "zuletzt": fmt(e["last"]), "neu": bool(e.get("neu")),
                 "erst": e["first"] == t0, "ueberwacht": e["ip"] in have, "info": (e.get("scan") or {}).get("text", ""),
                 "wieder": ("war schon mal da, gelöscht am " + fmt(e["wieder"]["zeit"])) if e.get("wieder") else ""} for e in rows]


def neu_ack(key=None):
    with LOCK:
        for k, e in REG["devs"].items():
            if key is None or k == key:
                e["neu"] = False
        save_reg()


def scan_default():
    try:
        scan_range(default_prefix(), register=True)
    except Exception:
        pass


def discover_loop():
    STOP.wait(6)
    while not STOP.is_set():
        scan_default()
        STOP.wait(max(60, int(cfg.get("discover", 300))))


def fast_new_loop():
    """Schnelle Suche nach NEUEN Geraeten: alle 20 Sek. nur die noch unbekannten Adressen anpingen und den ARP-Cache lesen.
    So wird ein Geraet gemeldet, sobald es online geht, ohne auf die grosse Suche (Einstellung) zu warten."""
    STOP.wait(30)
    while not STOP.is_set():
        try:
            if REG.get("baseline"):
                prefix = default_prefix()
                with LOCK:
                    known = {e["ip"] for e in REG["devs"].values()} | {e["mac"] for e in REG["devs"].values() if e.get("mac")}
                ips = [f"{prefix}.{i}" for i in range(1, 255) if f"{prefix}.{i}" not in known]
                with cf.ThreadPoolExecutor(48) as ex:
                    pings = dict(zip(ips, ex.map(quick_ping, ips)))
                arp = {ip: mac for ip, mac in arp_table().items() if ip.startswith(prefix + ".")}
                hosts = []
                with LOCK:
                    macs_known = {e["mac"] for e in REG["devs"].values() if e.get("mac")}
                    ips_known = {e["ip"] for e in REG["devs"].values()}
                for ip in set(ips) | set(arp):
                    mac = arp.get(ip, "")
                    if (mac and mac in macs_known) or (not mac and ip in ips_known):
                        continue
                    if pings.get(ip) is None and not mac:
                        continue
                    hosts.append({"ip": ip, "mac": mac, "belegt": True, "name": best_name(mac, quick_name(ip))})
                if hosts:
                    reg_update(hosts)
                    threading.Thread(target=vendor_worker, args=([h["mac"] for h in hosts if h["mac"]],), daemon=True).start()
        except Exception:
            pass
        STOP.wait(20)


# ---------------------------------------------------------------- Beenden
def stop_all():
    try:
        save_hist()
    except Exception:
        pass
    STOP.set()
    if SERVER:
        SERVER.shutdown()


# ---------------------------------------------------------------- Verlauf (Diagramme)
VERLAUF = os.path.join(DATA_DIR, "verlauf.json")
STAT = {}   # ip -> zuletzt online/offline, Dauer der letzten Phasen, Summen
HIST = {"m": {}, "h": {}}                                     # ip -> {bucket: [ok, gesamt, ms_summe, ms_n]}
TH = {k: {"m": {}, "h": {}} for k in ("pc", "router")}        # bucket -> [rx_summe, tx_summe, n]
RANGES = {"m": (60, 60, "m", 0), "h": (24, 3600, "h", 0), "d": (7, 86400, "h", 0), "w": (5, 604800, "h", 4 * 86400)}
WTAGE = ["Mo", "Di", "Mi", "Do", "Fr", "Sa", "So"]


def bump(d, k, vals):
    a = d.get(k)
    if a is None:
        d[k] = list(vals)
    else:
        for i, v in enumerate(vals):
            a[i] += v


def rec_check(ip, up, ms):
    t = time.time()
    vals = [1 if up else 0, 1, ms if up and ms else 0, 1 if up and ms else 0]
    bump(HIST["m"].setdefault(ip, {}), int(t // 60 * 60), vals)
    bump(HIST["h"].setdefault(ip, {}), int(t // 3600 * 3600), vals)


def rec_traffic(key, rx, tx):
    t = time.time()
    bump(TH[key]["m"], int(t // 60 * 60), [rx, tx, 1])
    bump(TH[key]["h"], int(t // 3600 * 3600), [rx, tx, 1])


def prune_hist():
    t = time.time()
    for ip in HIST["m"]:
        for k in [k for k in HIST["m"][ip] if k < t - 26 * 3600]:
            del HIST["m"][ip][k]
    for ip in HIST["h"]:
        for k in [k for k in HIST["h"][ip] if k < t - 36 * 86400]:
            del HIST["h"][ip][k]
    for key in TH:
        for k in [k for k in TH[key]["m"] if k < t - 26 * 3600]:
            del TH[key]["m"][k]
        for k in [k for k in TH[key]["h"] if k < t - 36 * 86400]:
            del TH[key]["h"][k]


def save_hist():
    try:
        with LOCK:
            prune_hist()
            data = json.dumps({"HIST": HIST, "TH": TH, "STAT": STAT})
        with open(VERLAUF, "w", encoding="utf-8") as f:
            f.write(data)
    except Exception:
        pass


def load_hist():
    try:
        with open(VERLAUF, encoding="utf-8") as f:
            STAT.update(json.load(f).get("STAT", {}))
    except Exception:
        pass
    try:
        with open(VERLAUF, encoding="utf-8") as f:
            d = json.load(f)
        for g in ("m", "h"):
            HIST[g] = {ip: {int(k): v for k, v in b.items()} for ip, b in d["HIST"][g].items()}
            for key in TH:
                TH[key][g] = {int(k): v for k, v in d["TH"][key][g].items()}
    except Exception:
        pass


def chart_data(rng, dev):
    n, step, src, base = RANGES.get(rng, RANGES["m"])
    off = time.localtime().tm_gmtoff
    cur = int((time.time() + off - base) // step)
    idxs = list(range(cur - n + 1, cur + 1))

    def agg(srcdict, width):
        out = {}
        for ts, v in srcdict.items():
            i = int((ts + off - base) // step)
            if cur - n < i <= cur:
                acc = out.setdefault(i, [0] * width)
                for j in range(width):
                    acc[j] += v[j]
        return out

    with LOCK:
        ips = list(HIST[src]) if dev == "all" else [dev]
        tot = {}
        for ip in ips:
            for i, v in agg(HIST[src].get(ip, {}), 4).items():
                acc = tot.setdefault(i, [0, 0, 0, 0])
                for j in range(4):
                    acc[j] += v[j]
        tr = {key: agg(TH[key][src], 3) for key in TH}
    labels = []
    for i in idxs:
        t0 = i * step + base - off
        lt = time.localtime(t0)
        if rng == "m":
            labels.append(time.strftime("%H:%M", lt))
        elif rng == "h":
            labels.append(time.strftime("%H:00", lt))
        elif rng == "d":
            labels.append(WTAGE[lt.tm_wday] + " " + time.strftime("%d.%m.", lt))
        else:
            labels.append("ab " + time.strftime("%d.%m.", lt))
    avail = [round(100 * tot[i][0] / tot[i][1], 1) if i in tot and tot[i][1] else None for i in idxs]
    ms = [round(tot[i][2] / tot[i][3], 1) if i in tot and tot[i][3] else None for i in idxs]
    out = {"labels": labels, "avail": avail, "ms": ms}
    for key in TH:
        out[key + "_rx"] = [round(tr[key][i][0] / tr[key][i][2]) if i in tr[key] and tr[key][i][2] else None for i in idxs]
        out[key + "_tx"] = [round(tr[key][i][1] / tr[key][i][2]) if i in tr[key] and tr[key][i][2] else None for i in idxs]
    return out


# ---------------------------------------------------------------- Datenverkehr
import urllib.request

TRAFFIC = {"pc": {"rx": [], "tx": [], "sum_rx": 0, "sum_tx": 0},
           "router": {"rx": [], "tx": [], "sum_rx": 0, "sum_tx": 0, "ok": None, "ip": ""}}


def pc_bytes():
    try:
        if ga.IS_WIN:
            out = ga.run(["netstat", "-e"], 5)
            m = re.search(r"^\s*Bytes\s+(\d+)\s+(\d+)", out, re.M)
            return (int(m.group(1)), int(m.group(2))) if m else None
        rx = tx = 0
        with open("/proc/net/dev") as f:
            for line in list(f)[2:]:
                name, data = line.split(":", 1)
                if name.strip() == "lo":
                    continue
                c = data.split()
                rx += int(c[0])
                tx += int(c[8])
        return rx, tx
    except Exception:
        return None


def find_gateway():
    if cfg.get("router"):
        return cfg["router"]
    if ga.IS_WIN:
        m = re.search(r"(?:Standardgateway|Default Gateway)[ .]*:\s*(\d+\.\d+\.\d+\.\d+)", ga.run(["ipconfig"], 6))
    else:
        m = re.search(r"default via (\d+\.\d+\.\d+\.\d+)", ga.run(["ip", "route"], 4))
    return m.group(1) if m else "192.168.178.1"


def router_bytes(gw):
    """Gesamt-Zaehler des Routers per UPnP (Fritzbox ohne Anmeldung: Port 49000)."""
    svc = "urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1"
    body = ('<?xml version="1.0"?><s:Envelope xmlns:s="http://schemas.xmlsoap.org/soap/envelope/" '
            's:encodingStyle="http://schemas.xmlsoap.org/soap/encoding/"><s:Body>'
            f'<u:GetAddonInfos xmlns:u="{svc}"/></s:Body></s:Envelope>')
    try:
        req = urllib.request.Request(
            f"http://{gw}:49000/igdupnp/control/WANCommonIFC1", data=body.encode(),
            headers={"Content-Type": 'text/xml; charset="utf-8"', "SOAPAction": f'"{svc}#GetAddonInfos"'})
        with urllib.request.urlopen(req, timeout=2) as r:
            x = r.read(20000).decode("utf-8", "replace")
        def g(*names):
            for n in names:
                m = re.search(rf"<{n}>(\d+)</{n}>", x)
                if m:
                    return int(m.group(1))
        rx = g("NewX_AVM_DE_TotalBytesReceived64", "NewTotalBytesReceived")
        tx = g("NewX_AVM_DE_TotalBytesSent64", "NewTotalBytesSent")
        return (rx, tx) if rx is not None and tx is not None else None
    except Exception:
        return None


def traffic_loop():
    last = {"pc": None, "router": None}
    gw, gw_t = None, 0
    while not STOP.is_set():
        t = time.time()
        if cfg.get("router"):
            gw = cfg["router"]
        elif gw is None or t - gw_t > 60:
            gw, gw_t = find_gateway(), t
        TRAFFIC["router"]["ip"] = gw
        for key, val in (("pc", pc_bytes()), ("router", router_bytes(gw))):
            T = TRAFFIC[key]
            if key == "router":
                T["ok"] = val is not None
            if val is None:
                last[key] = None
                continue
            if last[key]:
                dt = max(0.5, t - last[key][0])
                drx, dtx = val[0] - last[key][1], val[1] - last[key][2]
                if drx >= 0 and dtx >= 0:
                    T["rx"].append(round(drx / dt))
                    T["tx"].append(round(dtx / dt))
                    with LOCK:
                        rec_traffic(key, drx / dt, dtx / dt)
                    T["sum_rx"] += drx
                    T["sum_tx"] += dtx
                    del T["rx"][:-120], T["tx"][:-120]
            last[key] = (t, val[0], val[1])
        STOP.wait(3)


# ---------------------------------------------------------------- Geschwindigkeitstest (Internet: Download / Upload / Ping)
SPEED = {"state": "leer", "down": None, "up": None, "ping": None, "zeit": None, "fehler": ""}
SPEED_BASE = os.environ.get("IPM_SPEED_BASE", "https://speed.cloudflare.com")


def _speed_conn():
    import http.client
    u = urlparse(SPEED_BASE)
    if u.scheme == "http":
        return http.client.HTTPConnection(u.hostname, u.port or 80, timeout=15)
    return http.client.HTTPSConnection(u.hostname, u.port or 443, timeout=15, context=ssl_ctx())


def speedtest_run():
    global SPEED
    SPEED.update(state="laeuft", down=None, up=None, ping=None, fehler="", phase="Ping")
    try:
        c = _speed_conn()
        ms = []
        for i in range(5):
            t = time.time()
            c.request("GET", "/__down?bytes=0")
            c.getresponse().read()
            if i:                                        # die erste Anfrage baut nur die Verbindung auf
                ms.append((time.time() - t) * 1000)
        SPEED["ping"] = round(min(ms))
        SPEED["phase"] = "Download"
        got, t0 = 0, time.time()
        while time.time() - t0 < 8 and got < 100e6:
            c.request("GET", "/__down?bytes=25000000")
            r = c.getresponse()
            while True:
                b = r.read(65536)
                if not b:
                    break
                got += len(b)
                SPEED["down"] = round(got * 8 / 1e6 / max(0.2, time.time() - t0), 1)
                if time.time() - t0 > 8:
                    break
            if time.time() - t0 > 8:
                c.close()
                c = _speed_conn()
        SPEED["down"] = round(got * 8 / 1e6 / max(0.2, time.time() - t0), 1)
        SPEED["phase"] = "Upload"
        blob = b"0" * 2000000
        sent, t0 = 0, time.time()
        while time.time() - t0 < 6 and sent < 40e6:
            c.request("POST", "/__up", body=blob, headers={"Content-Type": "application/octet-stream"})
            c.getresponse().read()
            sent += len(blob)
            SPEED["up"] = round(sent * 8 / 1e6 / max(0.2, time.time() - t0), 1)
        SPEED.update(state="fertig", phase="", zeit=time.time())
    except Exception as e:
        SPEED.update(state="fehler", phase="", fehler=str(e)[:160])


def speedtest_start():
    if SPEED["state"] != "laeuft":
        SPEED["state"] = "laeuft"
        threading.Thread(target=speedtest_run, daemon=True).start()



HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8"><link rel="manifest" href="/manifest.json"><link rel="apple-touch-icon" href="/icon.png"><meta name="theme-color" content="#2f6bff">
<meta name="viewport" content="width=device-width,initial-scale=1"><title>IP Monitor</title>
<style>
:root{--ac:#2f6bff;--tx:#0f1f3d;--mu:#5b6b86;--ok:#12a150;--bad:#e5384a;--bd:#dce6f7}
*{box-sizing:border-box}body{margin:0;background:#f3f7fd;color:var(--tx);font:15px 'Segoe UI','Open Sans',Roboto,system-ui,sans-serif;-webkit-tap-highlight-color:transparent}
body.vc{background-color:#f3f7fd;background-image:linear-gradient(rgba(47,107,255,.06) 1px,transparent 1px),linear-gradient(90deg,rgba(47,107,255,.06) 1px,transparent 1px);background-size:36px 36px}
body.vb .only-c,body.vc .only-b{display:none!important}
main{max-width:1280px;margin:0 auto;padding:24px 28px 44px;display:flex;flex-direction:column;gap:22px}
button,input,textarea{font-family:inherit}
.row{display:flex;gap:12px;flex-wrap:wrap;align-items:center}
.card{background:#fff;border-radius:18px;padding:20px;border:1px solid #dce6f7;box-shadow:0 8px 26px rgba(47,107,255,.08)}
h1{margin:0;font-size:27px;font-weight:800;letter-spacing:-.02em}h2{margin:0;font-size:19px;font-weight:800}
.mu{color:var(--mu)}.mono{font-family:'DM Mono',ui-monospace,monospace}
.pill{padding:8px 16px;border-radius:99px;font-weight:700}
.btn{background:var(--ac);color:#fff;border:0;border-radius:12px;padding:0 24px;min-height:48px;font-size:16px;font-weight:800;cursor:pointer}
.btn:disabled{opacity:.5;cursor:default}.btn2{background:#e8f0ff;color:#1e4fd8;border:0;border-radius:12px;padding:0 16px;min-height:44px;font-size:14px;font-weight:700;cursor:pointer}
.lnk{background:none;border:0;color:#1e4fd8;text-decoration:underline;cursor:pointer;font-size:14px;min-height:44px;padding:0 6px}
.lnk.red{color:#a61e25}
textarea,.in{width:100%;border:2px solid var(--bd);border-radius:14px;padding:12px 14px;font-size:16px;color:var(--tx);background:#f3f7fd}
textarea{font-family:'DM Mono',monospace;resize:vertical}
.step{display:flex;gap:14px}.num{flex:none;width:30px;height:30px;border-radius:50%;background:var(--ac);color:#fff;display:flex;align-items:center;justify-content:center;font-weight:800}
.pv{min-height:44px;padding:0 18px;border-radius:99px;border:2px solid var(--bd);background:#fff;color:var(--tx);font-weight:700;font-size:15px;cursor:pointer}
.pv[aria-pressed=true]{background:var(--ac);border-color:var(--ac);color:#fff}
.seg{display:flex;background:#fff;border-radius:12px;padding:4px;box-shadow:0 2px 10px rgba(20,32,46,.08)}
.seg button{border:0;background:none;border-radius:9px;padding:0 16px;min-height:40px;font-weight:700;color:var(--mu);cursor:pointer;font-size:14px}
.seg button[aria-pressed=true]{background:var(--ac);color:#fff}
.radar{position:relative;width:280px;height:280px;border-radius:50%;background:radial-gradient(circle,#f3f6fb,#e4ebf5);border:2px solid var(--bd);overflow:hidden;margin:0 auto}
.radar .rg{position:absolute;border-radius:50%;border:1.5px dashed #b5c4d8}
.sweep{position:absolute;inset:0;border-radius:50%;background:conic-gradient(from 0deg,rgba(47,107,255,0) 0deg,rgba(47,107,255,.28) 70deg,rgba(47,107,255,0) 72deg);animation:spin 4.5s linear infinite}
.bl{position:absolute;width:14px;height:14px;margin:-7px 0 0 -7px;border-radius:50%}
.bl i{position:absolute;inset:0;border-radius:50%;background:inherit;animation:blip 2.2s ease-out infinite}
.tb{flex:1 1 320px;min-width:0;background:#f3f7fd;border-radius:14px;padding:14px 16px}.tb h3{margin:0 0 8px;font-size:15px}
.tc{display:flex;align-items:flex-end;gap:2px;height:42px}.tc i{flex:1;border-radius:2px 2px 0 0;min-height:2px;background:var(--ac)}.tc.up i{background:#0d9488}
.big{font-size:24px;font-weight:800}
[data-act=info].ipl,.ipl{cursor:pointer;text-decoration:underline dotted;text-underline-offset:3px;color:var(--ac)}.ipl:hover{text-decoration:underline}
.ivs{display:grid;grid-template-columns:repeat(auto-fit,minmax(150px,1fr));gap:8px}.ivs>div{background:#f3f7fd;border-radius:12px;padding:10px 12px}.ivs b{display:block;font-size:17px;margin-top:2px}
.ivt{width:100%;border-collapse:collapse}.ivt td{padding:6px 8px;vertical-align:top;border-top:1px solid #e6eef9;word-break:break-word}.ivt td:first-child{width:38%;color:var(--mu)}
#iv h3{margin:6px 0 2px;font-size:15px}
button.logc,button.tline{border:0;text-align:left;font:inherit;color:inherit;cursor:pointer}button.logc:hover,.lrow:hover{outline:2px solid #d5e4ff}
button.tline{background:none;padding:2px 0;display:flex;gap:8px;flex-wrap:wrap;width:100%}
.lrow{display:flex;gap:12px;flex-wrap:wrap;align-items:baseline;background:#f3f7fd;border:0;border-radius:10px;padding:10px 14px;text-align:left;font:inherit;color:inherit;cursor:pointer;width:100%}
.cx{display:flex;justify-content:space-between;font-size:12px;color:var(--mu);margin-top:4px}
.lt th{text-align:left;color:var(--mu);font-weight:600;font-size:13px;padding:8px 10px;border-bottom:2px solid #e1e8f1}.lt td{padding:10px;border-bottom:1px solid #edf1f6;vertical-align:top;font-size:14px}
.lt .sm{display:block;color:var(--mu);font-size:12px}.lt .go{color:#0a6638;font-weight:700}.lt .no{color:#9b1c24;font-weight:700}
.nrow{display:grid;grid-template-columns:auto minmax(0,1fr) auto auto;gap:14px;align-items:center;padding:10px 4px;border-top:1px solid #e3eaf3}
.nrow:first-child{border-top:0}.nb{font-size:12px;font-weight:800;background:var(--ac);color:#fff;border-radius:99px;padding:3px 11px}.nb.old{background:#e3eaf3;color:var(--mu)}
.nm2{font-weight:700;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.tag2{font-size:12px;font-weight:700;background:#d4f3e2;color:#0a6638;border-radius:99px;padding:4px 10px}
@media(max-width:700px){.nrow{grid-template-columns:auto minmax(0,1fr)}.nrow>:nth-child(n+3){grid-column:1/-1}}
.rgrid{display:grid;grid-template-columns:repeat(auto-fill,minmax(158px,1fr));gap:10px}
.cell{display:flex;flex-direction:column;gap:2px;border:2px solid #bfe8d2;background:#fff;border-radius:12px;padding:9px 11px;cursor:pointer;position:relative;min-height:84px}
.cell.free{background:#f3f7fd;border-color:transparent;color:var(--mu)}.cell.sel{border-color:var(--ac);background:#eef1fb}.cell.mon{background:#e9f7ef;border-color:#9ad9b8;cursor:default}
.cell input{width:18px;height:18px;margin:0;accent-color:var(--ac)}.cell .top{display:flex;align-items:center;gap:8px}.cell .top b{font-size:17px}
.cell .nm{font-weight:700;font-size:13px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.cell .sm{font-size:11px;color:var(--mu)}
.cell .tag{position:absolute;right:8px;top:8px;font-size:11px;font-weight:700;background:#d4f3e2;color:#0a6638;border-radius:99px;padding:2px 8px}
.cell .dot{width:9px;height:9px;border-radius:50%;background:var(--ok);display:inline-block}.cell.free .dot{background:#b5c4d8}
.grid{display:grid;grid-template-columns:repeat(auto-fill,minmax(250px,1fr));gap:18px}
.dev{border-top:6px solid var(--ok);display:flex;flex-direction:column;gap:11px;animation:rise .5s ease-out both}
.dev.off{border-top-color:var(--bad)}.dev.flash{animation:ring 1.4s ease-out}
.bdg{font-weight:800;padding:5px 14px;border-radius:99px;font-size:14px;background:#d4f3e2;color:#0a6638}.off .bdg{background:#fcd9db;color:#9b1c24}
.sp{display:flex;align-items:flex-end;gap:3px;height:36px}.sp span{flex:1;border-radius:3px;background:var(--ok);transform-origin:bottom;animation:grow .6s ease-out}.off .sp span{background:var(--bad);opacity:.4}
.logc{flex:1 1 230px;background:#f3f7fd;border-radius:14px;padding:12px 14px;display:flex;flex-direction:column;gap:2px;animation:rise .4s ease-out}
.map{position:relative;width:640px;height:470px;margin:0 auto}
.ln{position:absolute;left:320px;top:235px;height:2px;transform-origin:0 50%;background-size:24px 2px;animation:dash 1.2s linear infinite;opacity:.7}
.hub{position:absolute;left:284px;top:199px;width:72px;height:72px;border-radius:50%;background:#eef1fb;border:2px solid var(--ac);display:flex;align-items:center;justify-content:center;font-weight:800;font-size:13px;color:var(--ac);animation:hub 2.6s ease-out infinite}
.nd{position:absolute;width:120px;text-align:center;cursor:pointer;background:none;border:0;padding:0;color:var(--tx)}
.nd b{display:inline-block;width:20px;height:20px;border-radius:50%;vertical-align:top;background:var(--ok);animation:ringU 2s ease-out infinite}
.nd.u{display:flex;flex-direction:column-reverse;align-items:center}.nd.u .mono{margin:0 0 5px!important}
.nd.off b{background:var(--bad);animation:flick 1.1s infinite}
.stat{background:#fff;border-radius:16px;padding:16px;box-shadow:0 6px 24px rgba(20,32,46,.07)}.stat div:first-child{font-size:28px;font-weight:800;white-space:nowrap}
.term{background:#f3f7fd;border:1px solid var(--bd);border-radius:14px;padding:14px 16px;font:13px 'DM Mono',monospace;display:flex;flex-direction:column;gap:7px}
.cur{display:inline-block;width:9px;height:16px;background:var(--ac);animation:blink 1s steps(1) infinite}
.chip{font:13px 'DM Mono',monospace;color:#1e4fd8;background:#e8f0ff;border:1px solid #d5e4ff;border-radius:8px;padding:4px 10px;animation:popin .25s ease-out}
@keyframes spin{to{transform:rotate(360deg)}}@keyframes blip{0%{transform:scale(1);opacity:.9}100%{transform:scale(2.6);opacity:0}}
@keyframes rise{from{transform:translateY(14px);opacity:0}}@keyframes grow{from{transform:scaleY(.1)}}
@keyframes ring{0%{box-shadow:0 0 0 0 rgba(47,107,255,.5)}100%{box-shadow:0 0 0 14px rgba(47,107,255,0)}}
@keyframes ringU{0%{box-shadow:0 0 0 0 rgba(22,160,90,.6)}100%{box-shadow:0 0 0 16px rgba(22,160,90,0)}}
@keyframes flick{0%,100%{opacity:1}45%{opacity:.35}55%{opacity:1}70%{opacity:.55}}
@keyframes dash{to{background-position:24px 0}}@keyframes blink{50%{opacity:0}}@keyframes popin{from{transform:scale(.5);opacity:0}}
@keyframes hub{0%{box-shadow:0 0 0 0 rgba(47,107,255,.4)}100%{box-shadow:0 0 0 26px rgba(47,107,255,0)}}
.hdr{background:linear-gradient(120deg,#2f6bff,#1e4fd8);color:#fff;border-radius:18px;padding:16px 18px;box-shadow:0 10px 28px rgba(47,107,255,.3)}
.hdr h1,.hdr .mu{color:#fff}.hdr .mu{opacity:.85}.hdr>div:first-child{background:rgba(255,255,255,.2)!important}
.hdr .seg{background:rgba(255,255,255,.18);box-shadow:none}.hdr .seg button{color:#fff}.hdr .seg button[aria-pressed=true]{background:#fff;color:#1e4fd8}
.hdr label.mu{color:#fff}
.bdg.blink,.blink-t{animation:blinkx 1s ease-in-out infinite}@keyframes blinkx{0%,100%{opacity:1}50%{opacity:.18}}
@media (prefers-reduced-motion:reduce){.bdg.blink,.blink-t{animation:none;outline:3px solid currentColor;outline-offset:2px}}
@keyframes pulse{50%{transform:scale(1.06)}}
@media(max-width:700px){.hdr{order:-9}#cards{order:-8}#funkcard{order:-4}#lastcard{order:-7}#newcard{order:-6}#rangecard{order:-5}main{padding:12px 12px 34px;gap:14px}h1{font-size:22px}.card{padding:16px;border-radius:16px}.map{transform:scale(.52);transform-origin:top left;margin:0;height:250px}#rangecard .rgrid{grid-template-columns:repeat(auto-fill,minmax(130px,1fr))}}
button:focus-visible,input:focus-visible,textarea:focus-visible{outline:3px solid #8b97f0;outline-offset:2px}
@media (prefers-reduced-motion:reduce){*{animation:none!important}}
</style></head><body class="vb">
<a id="appback" href="/m" hidden style="position:sticky;top:0;z-index:40;align-items:center;gap:8px;min-height:48px;padding:0 18px;background:#14213D;color:#fff;font-weight:700;text-decoration:none">‹ Zur Startseite</a>
<main>
<div class="row hdr"><div style="width:44px;height:44px;border-radius:14px;background:linear-gradient(135deg,#2f6bff,#1e4fd8);display:flex;align-items:center;justify-content:center"><svg width="24" height="24" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9" fill="none" stroke="#fff" stroke-width="2.2"/><circle cx="12" cy="12" r="3.2" fill="#fff"/></svg></div>
<div style="flex:1;min-width:170px"><h1>IP Monitor</h1><div class="mu" id="sub">Alle Geräte auf einen Blick</div></div>
<div class="seg" role="group" aria-label="Ansicht"><button id="vbB" aria-pressed="true" data-act="view" data-v="vb">Karten</button><button id="vbC" aria-pressed="false" data-act="view" data-v="vc">Netzkarte</button></div>
<span class="pill" id="pUp" style="background:#d4f3e2;color:#0a6638"></span><span class="pill" id="pDn" style="background:#fcd9db;color:#9b1c24"></span>
<label class="mu"><input type="checkbox" id="snd" checked> Ton</label>
</div>

<section class="card" id="trf"><div class="row" style="justify-content:space-between;margin-bottom:10px"><h2>Datenverkehr</h2><span class="mu" style="font-size:13px" id="trfinfo"></span></div>
<div class="row" style="align-items:stretch;gap:18px" id="trfbody"></div></section>
<section class="card" id="spd"><h2 style="margin:0 0 10px">Geschwindigkeit</h2><div id="spdbox"></div></section>

<section class="card" id="rangecard"><div class="row" style="justify-content:space-between;margin-bottom:10px"><div><h2>IP-Bereich <span id="rtitle" class="mono" style="font-weight:500">192.168.178.1 – .254</span></h2><div class="mu" style="font-size:13px" id="rinfo2">Noch nicht gescannt.</div></div>
<div class="row" style="gap:8px"><label for="rpre" class="mu" style="font-size:14px">Netz</label><input id="rpre" class="in mono" style="width:150px;padding:8px 12px;font-size:14px" placeholder="192.168.178" aria-label="Netz-Präfix"><button class="btn2" id="rscan" data-act="rscan">Bereich scannen</button></div></div>
<div class="row" style="gap:8px;margin-bottom:12px"><span id="rflt" class="row" style="gap:6px"></span>
<button class="btn2" data-act="rsel">Alle belegten wählen</button><button class="btn2" data-act="rclr">Auswahl leeren</button>
<button class="btn" id="rgo" data-act="rgo" style="margin-left:auto;min-height:44px;font-size:15px" disabled>Auswahl überwachen</button></div>
<div id="rgrid" class="rgrid"><div class="mu">Noch nicht gescannt. Auf „Bereich scannen“ tippen – es werden nur die belegten Adressen gesucht.</div></div>
<div class="mu" style="font-size:12px;margin-top:8px">.0 (Netzadresse) und .255 (Broadcast) sind reserviert und werden nicht angezeigt. „Belegt“ = antwortet auf Ping oder steht im ARP-Cache (auch Geräte, die Ping sperren).</div></section>

<section class="card" id="newcard"><div class="row" style="justify-content:space-between;margin-bottom:12px"><div><h2>Neue Geräte <span id="ncnt" class="pill" style="background:#e8f0ff;color:var(--ac)" hidden></span></h2><div class="mu" style="font-size:13px">Das Programm sucht alle 5 Minuten im Netz. Alles, was nach dem ersten Scan neu auftaucht, bleibt hier stehen, bis du es mit „Gesehen“ bestätigst.</div></div>
<div class="row" style="gap:8px"><span id="nflt" class="row" style="gap:6px"></span><button class="btn2" data-act="nackall">Alle als bekannt markieren</button></div></div>
<div id="nlist"></div></section>
<section class="card" id="funkcard"><div class="row" style="justify-content:space-between;margin-bottom:10px"><div><h2>Funk-Umgebung <span id="fcnt" class="pill" style="background:#e8f0ff;color:var(--ac)" hidden></span></h2><div class="mu" style="font-size:13px" id="finfo">WLAN-Netze und Bluetooth-Geräte in Reichweite. Der PC meldet seine Funde an diesen Server.</div></div>
<div class="row" style="gap:8px"><span id="fflt" class="row" style="gap:6px"></span><select id="fkat" class="in" style="padding:6px 10px;font-size:14px" aria-label="Kategorie"></select><button class="btn2" data-act="fauto" id="fautob">Überwachung</button><a class="btn2" href="/wohnung" style="text-decoration:none;display:inline-flex;align-items:center">Karte</a><button class="btn2" data-act="fack">Alle bestätigen</button><button class="btn2" data-act="fleer">Liste leeren</button></div></div>
<div id="flist" style="display:grid;gap:8px"></div><div id="fev" class="mu" style="font-size:13px;margin-top:10px;white-space:pre-line"></div></section>

<section class="card" id="lastcard"><div class="row" style="justify-content:space-between;margin-bottom:10px"><h2>Zuletzt online / offline</h2>
<div class="row" style="gap:8px"><label for="lsort" class="mu" style="font-size:14px">Sortieren</label><select id="lsort" class="in" style="width:auto;padding:8px 12px;font-size:14px"><option value="status">Offline zuerst</option><option value="on">Zuletzt online</option><option value="off">Zuletzt offline</option><option value="name">Name</option></select></div></div>
<div style="overflow-x:auto"><table class="lt" style="width:100%;min-width:940px;border-collapse:collapse"><thead><tr><th>Gerät</th><th>Status</th><th>Zuletzt online</th><th>Online-Dauer</th><th>Zuletzt offline</th><th>Offline-Dauer</th><th>Gesamt online</th><th>Gesamt offline</th></tr></thead><tbody id="lbody"></tbody></table></div>
<div class="mu" style="font-size:13px;margin-top:8px">Dauer = aktuelle Phase, falls das Gerät gerade so ist, sonst die letzte abgeschlossene Phase. „Gesamt“ zählt ab dem ersten Start der Überwachung.</div></section>

<section class="card" id="chartcard"><div class="row" style="justify-content:space-between;margin-bottom:12px"><h2>Verlauf</h2>
<div class="row" style="gap:8px"><select id="cdev" class="in" style="width:auto;padding:8px 12px;font-size:14px" aria-label="Gerät"></select><span id="crng" class="row" style="gap:6px"></span></div></div>
<div class="row" style="align-items:stretch;gap:18px"><div class="tb"><h3>Erreichbarkeit <span class="mu" style="font-weight:400">(% der Prüfungen mit Antwort)</span></h3><div id="ch1"></div></div>
<div class="tb"><h3>Antwortzeit <span class="mu" style="font-weight:400">(Ø ms)</span></h3><div id="ch2"></div></div></div>
<div class="row" style="align-items:stretch;gap:18px;margin-top:18px"><div class="tb"><h3>Internet am Router <span class="mu" style="font-weight:400">(Ø Mbit/s)</span></h3><div id="ch3"></div></div>
<div class="tb"><h3>Dieser PC <span class="mu" style="font-weight:400">(Ø Mbit/s)</span></h3><div id="ch4"></div></div></div>
<div class="row mu" style="gap:16px;margin-top:10px;font-size:13px"><span><b style="color:var(--ac)">▬</b> Download</span><span><b style="color:#0d9488">▬</b> Upload</span><span><b style="color:var(--ok)">▮</b> 100 %</span><span><b style="color:#e59a00">▮</b> teilweise</span><span><b style="color:var(--bad)">▮</b> überwiegend aus</span><span><b style="color:#c9d3df">▮</b> keine Daten</span></div></section>

<div class="row only-b" style="align-items:stretch">
<section class="card" style="flex:999 1 560px;min-width:0;display:flex;flex-direction:column;gap:18px">
<h2>Neue Geräte eintragen</h2>
<div class="step"><span class="num">1</span><div style="flex:1"><label for="ips" style="font-weight:700;display:block;margin-bottom:8px">Welche IP-Adressen?</label>
<textarea id="ips" rows="3" placeholder="192.168.178.20&#10;192.168.178.60-63, 10.0.0.5"></textarea>
<div class="row" style="gap:10px"><b id="found1" class="mu" style="font-size:14px"></b><button class="lnk" data-act="example">Beispiel einfügen</button></div></div></div>
<div class="step"><span class="num">2</span><div style="flex:1"><label for="nm" style="font-weight:700;display:block;margin-bottom:8px">Name oder Gruppe <span class="mu" style="font-weight:400">(optional, bei einer einzelnen IP)</span></label><input id="nm" class="in" placeholder="z. B. Drucker Büro"></div></div>
<div class="step"><span class="num">3</span><div style="flex:1"><div style="font-weight:700;margin-bottom:8px">Wie oft prüfen?</div><div class="row" id="ivs" style="gap:8px"></div></div></div>
<button class="btn" id="add1" data-act="add" style="align-self:flex-start">Überwachung starten</button>
</section>
<section class="card" style="flex:1 1 320px;min-width:0;display:flex;flex-direction:column;gap:12px"><h2>Radar</h2><div class="radar" id="radar"></div><div class="mu" style="text-align:center;font-size:14px" id="rinfo"></div></section>
</div>

<section class="card only-c" style="display:flex;flex-direction:column;gap:12px">
<div class="row"><label for="cmd" class="mono" style="color:var(--ac);font-weight:500">&gt; eintragen</label>
<input id="cmd" class="in" style="flex:1 1 340px;width:auto;font-family:'DM Mono',monospace" placeholder="192.168.178.20, 192.168.178.60-63, 10.0.0.5">
<input id="nmc" class="in" style="flex:0 1 200px;width:auto" placeholder="Name (bei 1 IP)">
<button class="btn2" data-act="scan">Netz scannen</button><button class="btn" id="add2" data-act="add">Eintragen</button></div>
<div class="row" style="gap:8px;min-height:30px" id="chips"></div>
</section>

<div class="grid only-b" id="cards"></div>
<section class="card only-b"><h2 style="margin-bottom:12px">Protokoll</h2><div class="row" style="align-items:stretch" id="logB"></div>
<div class="row" style="margin-top:12px"><button class="btn2" data-act="openlog" data-ip="">Gesamtes Protokoll öffnen</button><a class="lnk" href="/api/log.csv">als CSV laden</a><button class="lnk red" data-act="clear">Protokoll leeren</button><span class="mu" style="font-size:13px" id="pf"></span></div></section>

<div class="row only-c" style="align-items:flex-start">
<section class="card" style="flex:999 1 680px;min-width:0;overflow-x:auto"><div class="map" id="map"></div></section>
<div style="flex:1 1 330px;min-width:0;display:flex;flex-direction:column;gap:16px">
<div style="display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:12px" id="stats"></div>
<div class="row" style="gap:8px"><span class="mu">Prüfung alle</span><span id="ivc" class="row" style="gap:6px"></span></div>
<section class="term" id="term"></section>
<div class="row"><button class="btn2" data-act="openlog" data-ip="">Gesamtes Protokoll öffnen</button><a class="lnk" href="/api/log.csv">CSV</a><button class="lnk red" data-act="clear">leeren</button></div></div>
</div>

<section class="card" id="setcard"><div class="row" style="justify-content:space-between"><h2>Einstellungen &amp; Priorität</h2><button class="btn2" id="setbtn" type="button">Öffnen</button></div><div id="setbody" style="display:none;margin-top:14px"></div></section>

<div id="extra"></div>
</main>
<div id="lv" data-act="lvbg" style="display:none;position:fixed;inset:0;background:rgba(20,32,46,.55);z-index:50;align-items:flex-start;justify-content:center;padding:28px 14px;overflow:auto">
<div class="card" role="dialog" aria-modal="true" aria-label="Protokoll" style="width:min(1040px,100%);display:flex;flex-direction:column;gap:14px">
<div class="row" style="justify-content:space-between"><h2>Protokoll</h2><button class="btn2" data-act="lvclose">Schließen</button></div>
<div class="row" style="gap:10px"><select id="lvdev" class="in" style="width:auto;padding:9px 12px;font-size:14px" aria-label="Gerät"></select>
<select id="lvev" class="in" style="width:auto;padding:9px 12px;font-size:14px" aria-label="Ereignis"><option value="">Alle Ereignisse</option><option>EIN</option><option>AUS</option><option>NEU</option></select>
<input id="lvq" class="in" style="flex:1 1 200px;width:auto;padding:9px 12px;font-size:14px" placeholder="Suchen (Name, IP, Datum, Hinweis)">
<a class="lnk" href="/api/log.csv">CSV</a><button class="lnk red" data-act="clear">leeren</button></div>
<div class="mu" id="lvcount" style="font-size:13px"></div><div id="lvlist" style="display:flex;flex-direction:column;gap:6px"></div></div></div>
<div id="iv" data-act="ivbg" style="display:none;position:fixed;inset:0;background:rgba(20,32,46,.55);z-index:60;align-items:flex-start;justify-content:center;padding:18px 10px;overflow:auto">
<div class="card" role="dialog" aria-modal="true" aria-label="Geräte-Info" style="width:min(820px,100%);display:flex;flex-direction:column;gap:12px">
<div class="row" style="justify-content:space-between;gap:8px"><h2 id="ivh" style="margin:0;word-break:break-all">Geräte-Info</h2><button class="btn2" data-act="ivclose">Schließen</button></div>
<div id="ivb"></div></div></div>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let S=null,prev={},TEXT='',NAME='';
async function post(u,b){const r=await fetch(u,{method:'POST',body:JSON.stringify(b||{})});const j=await r.json();if(j.fehler)alert(j.fehler);return j}
function setView(v){document.body.className=v;$('#vbB').setAttribute('aria-pressed',v==='vb');$('#vbC').setAttribute('aria-pressed',v==='vc');try{localStorage.setItem('ipm_view',v)}catch(e){}}
try{setView(localStorage.getItem('ipm_view')||'vb')}catch(e){}
function parse(t){const have=new Set((S?S.devices:[]).map(d=>d.ip)),out=[],ok=o=>o.every(x=>x>=0&&x<=255);
 (t||'').split(/[\s,;]+/).filter(Boolean).forEach(tok=>{let m=tok.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)-(\d+)$/);
  if(m){const a=[+m[1],+m[2],+m[3]];for(let i=+m[4];i<=Math.min(+m[5],+m[4]+255);i++)if(ok([...a,i]))out.push(a.join('.')+'.'+i);return}
  m=tok.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);if(m&&ok(m.slice(1).map(Number)))out.push(tok)});
 return [...new Set(out)].filter(ip=>!have.has(ip))}
function typed(src){TEXT=src.value;if(src.id==='ips')$('#cmd').value=TEXT;else $('#ips').value=TEXT;refreshEntry()}
function refreshEntry(){const n=parse(TEXT).length;
 $('#found1').textContent=n?n+(n===1?' neue Adresse erkannt':' neue Adressen erkannt'):'Noch keine neue Adresse erkannt';$('#found1').style.color=n?'#0a6638':'';
 $('#add1').disabled=!n;$('#add2').disabled=!n;$('#add1').textContent=n?'Überwachung starten ('+n+')':'Überwachung starten';$('#add2').textContent=n?n+' eintragen':'Eintragen';
 $('#chips').innerHTML=n?parse(TEXT).slice(0,40).map(ip=>'<span class="chip">'+esc(ip)+'</span>').join('')+(n>40?'<span class="mu">+'+(n-40)+' weitere</span>':''):'<span class="mu" style="font-size:14px">Mehrere IPs mit Komma, Leerzeichen oder als Bereich (10-30). Enter trägt sie ein.</span>'}
$('#ips').oninput=e=>typed(e.target);$('#cmd').oninput=e=>typed(e.target);
$('#nm').oninput=e=>{NAME=e.target.value;$('#nmc').value=NAME};$('#nmc').oninput=e=>{NAME=e.target.value;$('#nm').value=NAME};
$('#cmd').onkeydown=e=>{if(e.key==='Enter')doAdd()};
async function doAdd(){if(!parse(TEXT).length)return;await post('/api/add',{ip:TEXT,name:NAME});TEXT='';NAME='';['#ips','#cmd','#nm','#nmc'].forEach(s=>$(s).value='');refreshEntry();load()}
function beep(up){if(!$('#snd').checked)return;try{const a=new AudioContext(),o=a.createOscillator(),g=a.createGain();o.connect(g);g.connect(a.destination);o.frequency.value=up?880:300;g.gain.value=.15;o.start();o.stop(a.currentTime+.35)}catch(e){}}
function ivBtns(cls){return [5,10,30,60,300].map(v=>`<button class="pv" aria-pressed="${S.interval===v}" data-act="iv" data-v="${v}">${v<60?v+' Sek.':v/60+' Min.'}</button>`).join('')}
function render(){
 const D=S.devices,up=D.filter(d=>d.status==='EIN').length,dn=D.filter(d=>d.status==='AUS').length;
 $('#pUp').textContent=up+' erreichbar';$('#pDn').textContent=dn+' nicht erreichbar';document.title=(dn?'('+dn+' AUS) ':'')+'IP Monitor';
 D.forEach(d=>{if(prev[d.ip]&&d.status&&prev[d.ip]!==d.status)beep(d.status==='EIN');prev[d.ip]=d.status});
 $('#ivs').innerHTML=ivBtns();$('#ivc').innerHTML=ivBtns();$('#rinfo').textContent='Prüfung alle '+S.interval+' Sek.';
 $('#radar').innerHTML='<div class="rg" style="inset:56px"></div><div class="rg" style="inset:104px"></div><div class="sweep"></div>'+D.slice(0,14).map((d,i)=>{const a=i*137.5*Math.PI/180,r=40+(i*37%85),c=d.status==='AUS'?'#d93a43':'#16a05a';
  return `<span class="bl" style="left:${Math.round(140+r*Math.cos(a))}px;top:${Math.round(140+r*Math.sin(a))}px;background:${c}">${d.status==='AUS'?'':'<i></i>'}</span>`}).join('');
 $('#cards').innerHTML=D.length?D.map(d=>{const off=d.status==='AUS',h=(d.hist||[]).map(v=>`<span style="height:${off?4:6+Math.min(30,v*2)}px"></span>`).join('');
  return `<article class="card dev ${off?'off':''}"><div class="row" style="justify-content:space-between"><span class="bdg${d.blink?' blink':''}">${d.status||'…'}</span><button class="lnk red" data-act="del" data-ip="${esc(d.ip)}" aria-label="Entfernen">×</button></div>
  <div><div style="font-weight:800;font-size:18px">${esc(d.name||d.auto||'Unbenannt')}</div><div class="mono mu ipl" data-act="info" data-ip="${esc(d.ip)}" style="font-size:14px">${esc(d.ip)}</div></div>
  <div class="sp">${h}</div><div class="row mu" style="justify-content:space-between;font-size:14px"><span>${esc(d.dauer)}</span><span>${d.ms!=null?d.ms+' ms':'—'}</span><span>${d.verf!=null?d.verf+' %':'—'}</span></div>
  <div class="row" style="gap:2px"><button class="lnk" data-act="info" data-ip="${esc(d.ip)}">auslesen</button><button class="lnk" data-act="chart" data-ip="${esc(d.ip)}">Verlauf</button><button class="lnk" data-act="ren" data-ip="${esc(d.ip)}" data-n="${esc(d.name)}">umbenennen</button></div></article>`}).join(''):'<div class="card mu">Noch keine IP – oben eintragen oder im Netz scannen.</div>';
 const logRow=l=>`<button class="logc" data-act="openlog" data-ip="${esc(l[1])}"><div class="row" style="gap:8px"><b style="color:${evc(l[3])}">${esc(l[3])}</b><span style="font-weight:700">${esc(l[2]||l[1])}</span></div><span class="mono mu" style="font-size:13px">${esc(l[0])}</span><span class="mu" style="font-size:13px">${esc(l[4])}</span></button>`;
 $('#logB').innerHTML=S.log.slice(0,8).map(logRow).join('')||'<span class="mu">Noch keine Ereignisse.</span>';$('#pf').textContent='gespeichert in '+S.pfad;
 // Netzkarte
 const M=D.slice(0,14),n=M.length;let ln='',nd='';
 M.forEach((d,i)=>{const t=2*Math.PI*i/Math.max(n,1)-Math.PI/2,x=320+235*Math.cos(t),y=235+160*Math.sin(t),len=Math.round(Math.hypot(x-320,y-235)-34),deg=(Math.atan2(y-235,x-320)*180/Math.PI).toFixed(1),c=d.status==='AUS'?'#d93a43':'#16a05a';
  ln+=`<div class="ln" style="width:${len}px;transform:rotate(${deg}deg);background-image:linear-gradient(90deg,${c} 50%,transparent 50%)"></div>`;
  const ab=y<215;nd+=`<button class="nd ${d.status==='AUS'?'off':''}${ab?' u':''}" style="left:${Math.round(x-60)}px;${ab?'bottom:'+Math.round(470-(y+10)):'top:'+Math.round(y-10)}px" data-act="info" data-ip="${esc(d.ip)}" aria-label="${esc(d.ip)} auslesen"><b></b><div class="mono" style="font-size:12px;margin-top:5px">${esc(d.ip)}</div><div class="mu" style="font-size:12px">${esc(d.name||d.auto||'')}</div></button>`});
 $('#map').innerHTML=ln+'<div class="hub">Router</div>'+nd+(D.length>14?`<div class="mu" style="position:absolute;right:0;bottom:0;font-size:13px">+${D.length-14} weitere (siehe Karten)</div>`:'');
 const ms=D.filter(d=>d.ms!=null),avg=ms.length?Math.round(ms.reduce((a,d)=>a+d.ms,0)/ms.length):0,vs=D.filter(d=>d.verf!=null),av=vs.length?(vs.reduce((a,d)=>a+d.verf,0)/vs.length).toFixed(1):'0.0';
 $('#stats').innerHTML=[[up,'EIN','#0a6638'],[dn,'AUS','#9b1c24'],[avg+' ms','Ø Antwortzeit',''],[av+' %','Verfügbarkeit','']].map(s=>`<div class="stat"><div style="color:${s[2]}">${s[0]}</div><div class="mu" style="font-size:13px;font-weight:400">${s[1]}</div></div>`).join('');
 $('#term').innerHTML='<div class="mu">protokoll.csv</div>'+S.log.slice(0,7).map(l=>`<button class="tline" data-act="openlog" data-ip="${esc(l[1])}"><span class="mu">${esc(l[0].slice(11))}</span><b style="color:${evc(l[3])}">${esc(l[3])}</b><span>${esc(l[2]||l[1])}</span><span class="mu">${esc(l[4])}</span></button>`).join('')+'<div class="row" style="gap:6px"><span style="color:var(--ac)">$</span><span class="cur"></span></div>'}
function mb(v){const m=v*8/1e6;return (m>=100?m.toFixed(0):m>=10?m.toFixed(1):m.toFixed(2))+' Mbit/s'}
function vol(b){return b>=1e9?(b/1e9).toFixed(2)+' GB':(b/1e6).toFixed(1)+' MB'}
function bars(a,cls){const w=a.slice(-40),mx=Math.max(1,...w);return '<div class="tc '+cls+'">'+w.map(v=>`<i style="height:${Math.max(2,Math.round(40*v/mx))}px"></i>`).join('')+'</div>'}
function trafficBox(title,T,note){const n=T.rx.length;if(!n)return `<div class="tb"><h3>${title}</h3><div class="mu">${note}</div></div>`;
 return `<div class="tb"><h3>${title}</h3><div class="row" style="gap:22px;align-items:flex-start"><div style="flex:1;min-width:130px"><div class="mu" style="font-size:13px">▼ Download</div><div class="big" style="color:var(--ac)">${mb(T.rx[n-1])}</div>${bars(T.rx,'')}<div class="mu" style="font-size:12px">seit Start: ${vol(T.sum_rx)}</div></div>
 <div style="flex:1;min-width:130px"><div class="mu" style="font-size:13px">▲ Upload</div><div class="big" style="color:#0d9488">${mb(T.tx[n-1])}</div>${bars(T.tx,'up')}<div class="mu" style="font-size:12px">seit Start: ${vol(T.sum_tx)}</div></div></div></div>`}
async function loadTraffic(){try{const T=await (await fetch('/api/traffic')).json();
 $('#trfbody').innerHTML=trafficBox('Dieser PC',T.pc,'Wird gemessen …')+trafficBox('Internet (Router '+esc(T.router.ip)+')',T.router,T.router.ok===false?'Router liefert keine Zähler (UPnP aus oder anderer Hersteller).':'Wird gemessen …');
 $('#trfinfo').innerHTML='alle 3 Sek. · <a class="lnk" data-act="router">Router-IP ändern</a> · <a class="lnk" href="/api/export.json">Alles exportieren (JSON)</a>'}catch(e){}}

let CR='m',CD='all',LOGALL=[];
const RN={m:'Minuten',h:'Stunden',d:'Tag',w:'Woche'};
function colA(v){return v==null?'#c9d3df':v>=99.5?'#16a05a':v>=50?'#e59a00':'#d93a43'}
function bars(vals,labels,fmt,colf,max){const W=600,H=130,n=vals.length,bw=W/n,mx=max||Math.max(1,...vals.map(v=>v||0));
 return '<svg viewBox="0 0 600 130" width="100%" height="130" preserveAspectRatio="none" role="img" aria-label="Balkendiagramm">'+vals.map((v,i)=>{const h=v==null?4:Math.max(3,H*v/mx);
  return `<rect x="${(i*bw+1).toFixed(1)}" y="${(H-h).toFixed(1)}" width="${Math.max(1,bw-2).toFixed(1)}" height="${h.toFixed(1)}" rx="2" fill="${colf(v)}"><title>${esc(labels[i])}: ${v==null?'keine Daten':fmt(v)}</title></rect>`}).join('')+'</svg>'+axis(labels)}
function axis(l){const n=l.length;return `<div class="cx"><span>${esc(l[0])}</span><span>${esc(l[Math.floor(n/2)])}</span><span>${esc(l[n-1])}</span></div>`}
function lines(rx,tx,labels){const W=600,H=130,n=rx.length,all=[...rx,...tx].filter(v=>v!=null),mx=Math.max(1,...all);
 const path=a=>{let d='',pen=false;a.forEach((v,i)=>{if(v==null){pen=false;return}const x=(i+.5)*W/n,y=H-3-(H-8)*v/mx;d+=(pen?'L':'M')+x.toFixed(1)+' '+y.toFixed(1);pen=true});return d};
 const hov=rx.map((v,i)=>`<rect x="${(i*W/n).toFixed(1)}" y="0" width="${(W/n).toFixed(1)}" height="${H}" fill="transparent"><title>${esc(labels[i])}: ▼ ${rx[i]==null?'–':mb(rx[i])}  ▲ ${tx[i]==null?'–':mb(tx[i])}</title></rect>`).join('');
 if(!all.length)return '<div class="mu" style="padding:30px 0;text-align:center">Noch keine Messwerte im Zeitraum.</div>';
 return `<svg viewBox="0 0 600 130" width="100%" height="130" preserveAspectRatio="none" role="img" aria-label="Liniendiagramm"><path d="${path(rx)}" fill="none" stroke="#2f6bff" stroke-width="2.4" vector-effect="non-scaling-stroke"/><path d="${path(tx)}" fill="none" stroke="#0d9488" stroke-width="2.4" vector-effect="non-scaling-stroke"/>${hov}</svg>`+axis(labels)+`<div class="mu" style="font-size:12px">Spitze: ${mb(mx)}</div>`}
async function loadChart(){try{const j=await (await fetch('/api/chart?range='+CR+'&dev='+encodeURIComponent(CD))).json();
 $('#ch1').innerHTML=bars(j.avail,j.labels,v=>v+' %',colA,100);
 $('#ch2').innerHTML=bars(j.ms,j.labels,v=>v+' ms',v=>v==null?'#c9d3df':'#2f6bff');
 $('#ch3').innerHTML=lines(j.router_rx,j.router_tx,j.labels);$('#ch4').innerHTML=lines(j.pc_rx,j.pc_tx,j.labels)}catch(e){}}
function chartCtl(){$('#crng').innerHTML=Object.keys(RN).map(k=>`<button class="pv" style="min-height:40px;padding:0 14px" aria-pressed="${CR===k}" data-act="range" data-v="${k}">${RN[k]}</button>`).join('');
 const sel=$('#cdev'),want='<option value="all">Alle Geräte</option>'+(S?S.devices:[]).map(d=>`<option value="${esc(d.ip)}">${esc(d.name||d.auto||d.ip)} (${esc(d.ip)})</option>`).join('');
 if(sel.dataset.k!==want){sel.innerHTML=want;sel.dataset.k=want}sel.value=CD}
$('#cdev').onchange=e=>{CD=e.target.value;loadChart()};
function renderLog(){const dv=$('#lvdev').value,ev=$('#lvev').value,q=$('#lvq').value.toLowerCase();
 const rows=LOGALL.filter(l=>(!dv||l[1]===dv)&&(!ev||l[3]===ev)&&(!q||l.join(' ').toLowerCase().includes(q)));
 $('#lvcount').textContent=rows.length+' von '+LOGALL.length+' Einträgen – Klick auf einen Eintrag öffnet das Gerät';
 $('#lvlist').innerHTML=rows.slice(0,500).map(l=>`<button class="lrow" data-act="logrow" data-ip="${esc(l[1])}"><span class="mono mu" style="font-size:13px">${esc(l[0])}</span><b style="color:${evc(l[3])};min-width:34px">${esc(l[3])}</b><span style="font-weight:700">${esc(l[2]||l[1])}</span><span class="mono mu" style="font-size:13px">${esc(l[1])}</span><span class="mu" style="font-size:13px">${esc(l[4])}</span></button>`).join('')||'<div class="mu">Keine Einträge.</div>'+(rows.length>500?'':'')}
async function openLog(ip){LOGALL=(await (await fetch('/api/log?all=1')).json()).log;
 $('#lvdev').innerHTML='<option value="">Alle Geräte</option>'+[...new Set(LOGALL.map(l=>l[1]))].map(i=>`<option value="${esc(i)}">${esc(i)}</option>`).join('');
 $('#lvdev').value=ip||'';$('#lvev').value='';$('#lvq').value='';renderLog();$('#lv').style.display='flex'}
['#lvdev','#lvev'].forEach(i=>$(i).onchange=renderLog);$('#lvq').oninput=renderLog;
document.addEventListener('keydown',e=>{if(e.key==='Escape'){$('#lv').style.display='none';$('#iv').style.display='none'}});

function fd(sec){sec=Math.max(0,Math.floor(sec));const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60),x=sec%60;return d?d+' d '+h+' Std':h?h+' Std '+m+' Min':m?m+' Min '+x+' s':x+' s'}
function ft(ts){return new Date(ts*1000).toLocaleString('de-DE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit',second:'2-digit'})}
function ago(ts){return 'vor '+fd(Date.now()/1000-ts)}
function renderLast(){if(!S)return;const now=Date.now()/1000,mode=$('#lsort').value;
 const rows=S.devices.map(d=>{const st=d.stat||{},up=d.status==='EIN',dn=d.status==='AUS',cur=d.since?now-d.since:0;
  return {d,name:(d.name||d.auto||d.ip),on:up?now:(st.on_ts||0),off:dn?now:(st.off_ts||0),rank:dn?0:up?1:2,
   cOn:up?'<span class="go">jetzt online</span>':st.on_ts?ft(st.on_ts)+'<span class="sm">'+ago(st.on_ts)+'</span>':'<span class="mu">noch nie gesehen</span>',
   dOn:up?'<b>'+fd(cur)+'</b><span class="sm">läuft</span>':st.on_dur?fd(st.on_dur)+'<span class="sm">letzte Phase</span>':'–',
   cOff:dn?'<span class="no">jetzt offline</span>':st.off_ts?ft(st.off_ts)+'<span class="sm">'+ago(st.off_ts)+'</span>':'<span class="mu">noch nie</span>',
   dOff:dn?'<b>'+fd(cur)+'</b><span class="sm">läuft</span>':st.off_dur?fd(st.off_dur)+'<span class="sm">letzte Phase</span>':'–',
   tOn:fd(st.tot_on||0),tOff:fd(st.tot_off||0)}});
 rows.sort((a,b)=>mode==='name'?a.name.localeCompare(b.name):mode==='on'?b.on-a.on:mode==='off'?b.off-a.off:a.rank-b.rank||a.name.localeCompare(b.name));
 $('#lbody').innerHTML=rows.map(r=>`<tr><td><b>${esc(r.name)}</b><span class="sm mono ipl" data-act="info" data-ip="${esc(r.d.ip)}">${esc(r.d.ip)}</span></td><td><span class="${r.d.status==='AUS'?'no':'go'}${r.d.blink?' blink-t':''}">${r.d.status||'…'}</span></td><td>${r.cOn}</td><td>${r.dOn}</td><td>${r.cOff}</td><td>${r.dOff}</td><td>${r.tOn}</td><td>${r.tOff}</td></tr>`).join('')||'<tr><td colspan="8" class="mu">Noch keine Geräte.</td></tr>'}
$('#lsort').onchange=renderLast;

let R=null,RSEL=new Set(),RF='all',RBUSY=false;
async function rscan(){if(RBUSY)return;RBUSY=true;$('#rscan').disabled=true;$('#rscan').textContent='Scan läuft …';$('#rgrid').innerHTML='<div class="mu">Scan läuft, einen Moment …</div>';
 try{const j=await (await fetch('/api/range?prefix='+encodeURIComponent($('#rpre').value.trim()))).json();
  if(j.fehler){$('#rgrid').innerHTML='<div style="color:#9b1c24">'+esc(j.fehler)+'</div>'}else{R=j;$('#rpre').value=j.prefix;RSEL=new Set();renderRange()}}catch(e){$('#rgrid').innerHTML='<div style="color:#9b1c24">Scan fehlgeschlagen.</div>'}
 RBUSY=false;$('#rscan').disabled=false;$('#rscan').textContent='Bereich scannen'}
function renderRange(){if(!R)return;const mon=new Set((S?S.devices:[]).map(d=>d.ip)),H=R.hosts;
 $('#rtitle').textContent=R.prefix+'.1 – .254';$('#rinfo2').textContent=R.belegt+' von 254 Adressen belegt · gescannt '+R.zeit.slice(11)+' ('+R.dauer+' s)';
 const nb=H.filter(h=>h.belegt).length,nf=254-nb;
 $('#rflt').innerHTML=[['all','Alle (254)'],['b','Belegt ('+nb+')'],['f','Frei ('+nf+')']].map(x=>`<button class="pv" style="min-height:38px;padding:0 14px;font-size:14px" aria-pressed="${RF===x[0]}" data-act="rf" data-v="${x[0]}">${x[1]}</button>`).join('');
 const rows=H.filter(h=>RF==='all'||(RF==='b'?h.belegt:!h.belegt));
 $('#rgrid').innerHTML=rows.map(h=>{const m=mon.has(h.ip),sel=RSEL.has(h.ip);
  return `<label class="cell ${h.belegt?'':'free'} ${sel&&!m?'sel':''} ${m?'mon':''}"><span class="top"><input type="checkbox" ${m||sel?'checked':''} ${m?'disabled':''} data-act="rpick" data-ip="${h.ip}" aria-label="${h.ip} auswählen"><b>.${h.n}</b><i class="dot" aria-hidden="true"></i></span>
  <span class="mono sm">${h.ip}</span><span class="nm">${h.belegt?esc(h.name||'(ohne Namen)'):'frei'}</span><span class="mono sm">${esc(h.mac||'')}${h.belegt&&!h.ping?' · kein Ping':''}</span>${m?'<span class="tag">überwacht</span>':''}</label>`}).join('')||'<div class="mu">Keine Einträge.</div>';
 const n=RSEL.size;$('#rgo').disabled=!n;$('#rgo').textContent=n?'Auswahl überwachen ('+n+')':'Auswahl überwachen'}
async function rgo(){if(!R||!RSEL.size)return;const items=[...RSEL].map(ip=>{const h=R.hosts.find(x=>x.ip===ip);return {ip,name:(h&&h.belegt&&h.name&&h.name!=='Dieser PC')?h.name:(h&&h.name==='Dieser PC'?'Dieser PC':'')}});
 await post('/api/add',{items});RSEL=new Set();await load();renderRange()}
const evc=e=>e==='EIN'?'#0a6638':e==='NEU'?'#2f6bff':'#9b1c24';
let NL=[],NF='n';
async function loadNeu(){try{NL=(await (await fetch('/api/neu')).json()).liste;renderNeu()}catch(e){}}
function renderNeu(){const nn=NL.filter(x=>x.neu).length,c=$('#ncnt');c.hidden=!nn;c.textContent=nn+' neu';
 $('#nflt').innerHTML=[['n','Neu ('+nn+')'],['a','Alle erkannten ('+NL.length+')']].map(x=>`<button class="pv" style="min-height:38px;padding:0 14px;font-size:14px" aria-pressed="${NF===x[0]}" data-act="nf" data-v="${x[0]}">${x[1]}</button>`).join('');
 const rows=NL.filter(x=>NF==='a'||x.neu);
 $('#nlist').innerHTML=rows.map(x=>`<div class="nrow"><span class="nb ${x.neu?'':'old'}" ${x.wieder?'style="background:#7a5cff;color:#fff"':''}>${x.neu?(x.wieder?'WIEDER DA':'NEU'):'bekannt'}</span><div style="min-width:0"><div class="nm2">${esc(x.name||'(ohne Namen)')}</div><div class="mono mu" style="font-size:12px">${esc(x.ip)}${x.mac?' · '+esc(x.mac):''}</div>${x.wieder?'<div style="font-size:12px;color:#7a5cff;font-weight:600">'+esc(x.wieder)+'</div>':''}${x.info?'<div class="mu" style="font-size:12px">'+esc(x.info)+'</div>':''}</div><div class="mu" style="font-size:13px">${x.erst?'beim Erstscan':'entdeckt '+esc(x.zeit)}</div><div class="row" style="gap:6px;justify-content:flex-end">${x.ueberwacht?'<span class="tag2">überwacht</span>':`<button class="btn2" data-act="nwatch" data-ip="${esc(x.ip)}" data-name="${esc(x.name)}">Überwachen</button>`}${x.neu?`<button class="btn2" data-act="nack" data-k="${esc(x.key)}">Gesehen</button>`:''}</div></div>`).join('')||'<div class="mu">'+(NF==='n'?'Keine neuen Geräte. Sobald ein neues Gerät ins Netz kommt, erscheint es hier.':'Noch nichts erkannt.')+'</div>'}

let FK=null,FV='wlan',FKAT='',FANON=false;
let IVK=null;async function loadFunk(){try{FK=await (await fetch('/api/funk')).json();renderFunk();if(IVK&&$('#iv').style.display==='flex'){const y=$('#iv').scrollTop;openFunk(IVK,1);$('#iv').scrollTop=y}}catch(e){}}
function dist(r,t){if(r==null)return '';const d=Math.max(.3,Math.min(99,Math.pow(10,((t==='wlan'?-40:-59)-r)/27)));return d<1?'< 1 m':'ca. '+(d>=3?Math.round(d):d.toFixed(1))+' m'}
function renderFunk(){if(!FK)return;const ae=document.activeElement;if(ae&&ae.closest&&ae.closest('#flist')&&/^(SELECT|INPUT|TEXTAREA)$/.test(ae.tagName))return;const dv=FK.dev,n=dv.filter(d=>d.in_range).length;$('#fcnt').hidden=!n;$('#fcnt').textContent=n+' in Reichweite';
 $('#fflt').innerHTML=[['wlan','WLAN'],['ble','Bluetooth'],['watch','Überwacht'],['neu','Neu']].map(([k,t])=>`<button class="pv" style="min-height:36px;padding:0 12px" aria-pressed="${FV===k}" data-act="fview" data-v="${k}">${t}</button>`).join('');
 $('#fautob').textContent='Überwachung: '+(FK.cfg.auto?'an':'aus');
 const ks=$('#fkat');if(ks.options.length!==FK.kategorien.length+1){ks.innerHTML='<option value="">Alle Kategorien</option>'+FK.kategorien.map(k=>'<option>'+esc(k)+'</option>').join('');ks.value=FKAT;ks.onchange=()=>{FKAT=ks.value;renderFunk()}}
 const L0=dv.filter(d=>(FV==='watch'?d.watch:FV==='neu'?d.neu:d.typ===FV)&&(!FKAT||d.kat===FKAT)),nAn=L0.filter(d=>d.anonym).length,L=FANON?L0:L0.filter(d=>!d.anonym),anBtn=nAn?`<button class="btn2" style="min-height:40px;width:100%;text-align:left" data-act="fanon">${FANON?'Anonyme Bluetooth-Geräte ausblenden':nAn+' anonyme Bluetooth-Geräte ausgeblendet (ohne Namen, Adresse wechselt) – anzeigen'}</button>`:'';
 $('#flist').innerHTML=anBtn+L.map(d=>`<div class="row" style="gap:10px;padding:10px 12px;border:1px solid var(--bd);border-radius:14px;background:#fff;flex-wrap:wrap"><span class="pill" style="background:${d.typ==='wlan'?'#2f6bff':'#7a5cff'};color:#fff">${d.typ==='wlan'?'WLAN':'BT'}</span>${d.neu?'<span class="pill" style="background:#f59e0b;color:#fff">NEU</span>':''}<div style="flex:1;min-width:140px;cursor:pointer" data-act="finfo" data-k="${esc(d.key)}"><b>${esc(d.anzeige)}</b> <span class="mu" style="font-size:12px">· Info</span><div class="mu" style="font-size:12px"><span class="pill" style="background:#e8f0ff;color:var(--ac);padding:1px 8px">${esc(d.kat)}</span></div><div class="mono mu" style="font-size:12px">${esc(d.mac)}${d.vendor?' · '+esc(d.vendor):''}${d.kanal?' · Kanal '+esc(d.kanal):''}</div><div class="mu" style="font-size:12px">${d.first?'gefunden <b>'+esc(ft(d.first))+'</b>':''}${!d.in_range&&d.last?' · zuletzt gesehen '+esc(ft(d.last)):''}</div></div><div class="mu" style="font-size:13px;text-align:right">${d.in_range?'<b style="color:var(--ac)">'+d.rssi+' dBm</b><br>'+dist(d.rssi,d.typ):'außer Reichweite'}</div><select class="in" style="padding:4px 6px;font-size:12px;max-width:120px" data-act="fkatset" data-k="${esc(d.key)}" aria-label="Kategorie ändern"><option value="">Auto</option>${FK.kategorien.map(k=>'<option'+(!d.kat_auto&&d.kat===k?' selected':'')+'>'+esc(k)+'</option>').join('')}</select><button class="btn2" style="min-height:36px" data-act="fwatch" data-k="${esc(d.key)}" data-w="${d.watch?0:1}">${d.watch?'✓ Überwacht':'Überwachen'}</button>${d.neu?`<button class="btn" style="min-height:36px" data-act="fack1" data-k="${esc(d.key)}">Gesehen</button>`:''}${d.watch?'':`<button class="btn2" style="min-height:36px;color:#9b1c24" data-act="fverw" data-k="${esc(d.key)}">Verwerfen</button>`}</div>`).join('')||'<div class="mu">Noch nichts gefunden. Es braucht einen Scanner (das PC-Programm).</div>';
 const q=Object.entries(FK.quellen||{}).map(([k,v])=>k+' ('+new Date(v.zeit*1000).toLocaleTimeString()+')').join(' · ');
 $('#finfo').textContent='Scanner: '+(q||'noch keiner aktiv')+'. Entfernung nur grob geschätzt.';
 $('#fev').textContent=FK.events.slice(-8).reverse().map(e=>e.zeit.slice(8,10)+'.'+e.zeit.slice(5,7)+'. '+e.zeit.slice(11,16)+'  '+e.art+'  '+e.name+' – '+e.text).join('\n')}
async function fact(b){await post('/api/funk/act',b);if(document.activeElement&&document.activeElement.blur)document.activeElement.blur();loadFunk()}

async function load(){try{S=await (await fetch('/api/state')).json();render();refreshEntry();chartCtl();renderLast();renderRange();loadNeu();loadFunk()}catch(e){}}
function kv(o){return Object.entries(o||{}).map(([k,v])=>'<span class="mu">'+esc(k)+':</span> '+esc(v)).join('<br>')}
async function info(ip){$('#extra').innerHTML='<div class="card">Lese '+esc(ip)+' aus …</div>';$('#extra').scrollIntoView({behavior:'smooth'});
 const d=await (await fetch('/api/scan?ip='+ip)).json();if(d.fehler){$('#extra').innerHTML='<div class="card" style="color:#9b1c24">'+esc(d.fehler)+'</div>';return}
 const r=(k,v)=>v?`<tr><td class="mu" style="width:190px;padding:5px 8px">${k}</td><td style="padding:5px 8px">${v}</td></tr>`:'';
 $('#extra').innerHTML=`<div class="card"><div class="row"><h2>${esc(d.ip)}</h2><button class="lnk" style="margin-left:auto" data-act="closex">schließen</button></div><table style="width:100%;border-collapse:collapse">
 ${r('Status',d.erreichbar?'erreichbar':'keine Ping-Antwort')}${r('Hostname',esc(d.hostname||''))}${r('MAC / Hersteller',esc((d.mac||'')+' '+(d.hersteller||'')))}${r('Betriebssystem-Tipp',esc((d.os_tipp||'')+(d.ttl?' (TTL '+d.ttl+')':'')))}
 ${r('Geräte-Tipp','<b>'+esc((d.typ_tipp||[]).join(', '))+'</b>')}${r('Erkannter Name','<b>'+esc(d.auto_name||'')+'</b>')}${r('Webserver',esc((d.server||[]).join(' | ')))}${r('mDNS',esc((d.mdns||[]).join(', ')))}${r('NetBIOS',esc((d.netbios||[]).join(', ')))}
 ${r('SNMP',kv(d.snmp))}${(d.upnp||[]).map(u=>r('UPnP',kv(u))).join('')}
 ${d.ports.map(p=>r('Port '+p.port+' <span class="mu">'+esc(p.dienst)+'</span>',esc(p.titel||'')+(p.zertifikat&&p.zertifikat.subject?' <span class="mu">'+esc(p.zertifikat.subject)+'</span>':''))).join('')}</table></div>`}

function ivRow(k,v){return v?`<tr><td>${k}</td><td>${v}</td></tr>`:''}
function recBar(pr,gone,txt,w){const N=12,full=Math.round(pr/100*N),mix=(a,b,k)=>a.map((v,i)=>Math.round(v+(b[i]-v)*k)),A=[229,72,77],B=[245,184,0],C=[22,163,74];let h='<div style="display:flex;gap:3px;'+(w?'max-width:'+w+'px;':'')+'margin:6px 0 2px">';for(let i=0;i<N;i++){const t=i/(N-1),c=t<.5?mix(A,B,t*2):mix(B,C,(t-.5)*2),on=i<full;h+='<span style="flex:1;height:'+(on?18:12)+'px;align-self:flex-end;border-radius:4px;background:rgba('+c.join(',')+','+(on?(gone?.5:1):.22)+')"></span>'}return h+'</div><div style="display:flex;justify-content:space-between;font-size:11px;color:#6B7A99"><span>schlecht</span><b style="color:#0F1F3D;font-size:13px">'+txt+'</b><span>sehr gut</span></div>'}
function sigBar(r,gone,w){if(r==null)return '';const pr=Math.max(0,Math.min(100,Math.floor((r+100)*100/60)));return recBar(pr,gone,(gone?'zuletzt ':'')+r+' dBm',w)}
let SPD_EL=null,SPD_TM=null;
function spdBar(v,col){const N=12,f=v==null?0:Math.round(Math.min(1,Math.log10(1+v)/Math.log10(1001))*N),mix=(a,b,k)=>a.map((x,i)=>Math.round(x+(b[i]-x)*k)),A=[229,72,77],B=[245,184,0],C=[22,163,74];let h='<div style="display:flex;gap:3px;margin:6px 0">';for(let i=0;i<N;i++){const t=i/(N-1),c=t<.5?mix(A,B,t*2):mix(B,C,(t-.5)*2);h+='<span style="flex:1;height:14px;border-radius:4px;background:'+(i<f?'rgb('+c.join(',')+')':'#E3EAF6')+'"></span>'}return h+'</div>'}
async function spdRender(){const el=SPD_EL;if(!el||!document.body.contains(el)){clearInterval(SPD_TM);SPD_TM=null;return}
 let S={},T={};try{S=await (await fetch('/api/speedtest')).json();T=await (await fetch('/api/traffic')).json()}catch(e){}
 const m=v=>v==null?'–':(v>=100?v.toFixed(0):v.toFixed(1)).replace('.',',')+' Mbit/s',R=(T.router&&T.router.ok&&T.router.rx&&T.router.rx.length)?T.router:(T.pc||{rx:[],tx:[]}),n=(R.rx||[]).length,run=S.state==='laeuft';
 const live=n?'<div class="mu" style="font-size:13px;margin-bottom:4px">Gerade jetzt ('+(R===T.pc?'dieser PC':'Internet am Router')+')</div><div style="display:flex;gap:18px;font-weight:700"><span style="color:#2f6bff">▼ '+m(R.rx[n-1]*8/1e6)+'</span><span style="color:#0d9488">▲ '+m(R.tx[n-1]*8/1e6)+'</span></div>':'';
 el.innerHTML=live+'<div style="height:10px"></div><div class="mu" style="font-size:13px">Messung zum Internet'+(run?' · läuft: '+esc(S.phase||''):S.zeit?' · zuletzt '+new Date(S.zeit*1000).toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'}):'')+'</div>'
 +'<div style="display:flex;gap:16px;flex-wrap:wrap"><div style="flex:1;min-width:130px"><div class="mu" style="font-size:13px">▼ Download</div><div style="font-size:26px;font-weight:800;color:#2f6bff">'+m(S.down)+'</div>'+spdBar(S.down)+'</div><div style="flex:1;min-width:130px"><div class="mu" style="font-size:13px">▲ Upload</div><div style="font-size:26px;font-weight:800;color:#0d9488">'+m(S.up)+'</div>'+spdBar(S.up)+'</div></div>'
 +'<div class="mu" style="font-size:14px">Ping: <b>'+(S.ping!=null?S.ping+' ms':'–')+'</b></div>'+(S.state==='fehler'?'<div style="color:#e5384a;margin:6px 0">Messung fehlgeschlagen: '+esc(S.fehler||'')+'</div>':'')
 +'<button class="btn2" '+(run?'disabled':'')+' onclick="spdStart()" style="margin-top:10px;min-height:44px;width:100%">'+(run?'Messung läuft …':'Geschwindigkeit messen')+'</button><div class="mu" style="font-size:12px;margin-top:6px">Misst die Leitung des Servers (NAS) ins Internet, dauert ca. 20 Sek.</div>'}
async function spdStart(){try{await fetch('/api/speedtest',{method:'POST',body:'{}'})}catch(e){}spdRender()}
function spdMount(el){SPD_EL=el;spdRender();clearInterval(SPD_TM);SPD_TM=setInterval(spdRender,2000)}
function ivSec(t,rows){const h=rows.join('');return h?`<h3>${t}</h3><table class="ivt">${h}</table>`:''}
function ivBase(d){const st=d.stat||{},now=Date.now()/1000,up=d.status==='EIN',dn=d.status==='AUS';
 const box=(k,v)=>`<div><span class="mu" style="font-size:12px">${k}</span><b>${v}</b></div>`;
 const cur=d.ms!=null?d.ms:((d.hist||[]).slice(-1)[0]||0),ok=!dn&&cur>0,prq=ok?Math.max(5,Math.min(100,Math.round(100-Math.log10(Math.max(cur,20)/20)/Math.log10(25)*95))):0,spark=recBar(prq,false,ok?(cur>=100?Math.round(cur):cur)+' ms Antwortzeit':(dn?'Gerät antwortet nicht':'–'),null);
 return `<div class="row" style="gap:10px"><span class="bdg">${esc(d.status||'…')}</span><b style="font-size:18px">${esc(d.name||d.auto||'Unbenannt')}</b><span class="mono mu">${esc(d.ip)}</span></div>
 <div class="ivs">${box('Status seit',esc(d.dauer||'–'))}${box('Antwortzeit',d.ms!=null?d.ms+' ms':'–')}${box('Verfügbarkeit',d.verf!=null?d.verf+' %':'–')}${box('Gesamt online',fd(st.tot_on||0))}${box('Gesamt offline',fd(st.tot_off||0))}</div>${spark}`+
 ivSec('Verlauf dieses Geräts',[
  ivRow('Zuletzt online',up?'<b style="color:#0a6638">jetzt online</b>':st.on_ts?esc(ft(st.on_ts))+' <span class="mu">('+ago(st.on_ts)+')</span>':'noch nie gesehen'),
  ivRow(up?'Online-Phase (läuft)':'Letzte Online-Phase',up&&d.since?fd(now-d.since):st.on_dur?fd(st.on_dur):''),
  ivRow('Zuletzt offline',dn?'<b style="color:#9b1c24">jetzt offline</b>':st.off_ts?esc(ft(st.off_ts))+' <span class="mu">('+ago(st.off_ts)+')</span>':'noch nie'),
  ivRow(dn?'Offline-Phase (läuft)':'Letzte Offline-Phase',dn&&d.since?fd(now-d.since):st.off_dur?fd(st.off_dur):'')])+
 ivSec('Überwachung',[ivRow('Priorität',esc(d.prio||'normal')),ivRow('Ton online',esc(d.ton_online||'std')),ivRow('Ton offline',esc(d.ton_offline||'std')),ivRow('Info bei EIN/AUS',d.meldung==='ja'?'<b>an</b>':'aus')])}
function ivNet(d,router){const pre=d.ip.split('.').slice(0,3).join('.'),same=(S?S.devices:[]).filter(x=>x.ip.startsWith(pre+'.')),on=same.filter(x=>x.status==='EIN').length;
 return ivSec('Netzwerk',[ivRow('IP-Adresse','<span class="mono">'+esc(d.ip)+'</span>'),ivRow('Netz (vermutet)','<span class="mono">'+pre+'.0/24</span>'),
  ivRow('Router / Gateway',router?'<span class="mono">'+esc(router)+'</span>'+(router===d.ip?' <b>(dieses Gerät)</b>':''):''),
  ivRow('Überwachte Geräte im Netz',same.length+' <span class="mu">('+on+' online, '+(same.length-on)+' offline)</span>')])}
function ivScan(d){if(d.fehler)return '<div style="color:#9b1c24">'+esc(d.fehler)+'</div>';
 const ports=(d.ports||[]).map(p=>{const c=p.zertifikat&&p.zertifikat.subject?'<div class="mu" style="font-size:13px">Zertifikat: '+esc(p.zertifikat.subject)+(p.zertifikat.issuer?' · von '+esc(p.zertifikat.issuer):'')+(p.zertifikat.gueltig_bis?' · gültig bis '+esc(p.zertifikat.gueltig_bis):'')+'</div>':'';
  const b=p.banner?'<div class="mu mono" style="font-size:12px;white-space:pre-wrap;max-height:70px;overflow:auto">'+esc(p.banner.slice(0,240))+'</div>':'';
  return ivRow('Port <b>'+p.port+'</b> <span class="mu">'+esc(p.dienst)+'</span>',esc(p.titel||'offen')+c+b)});
 return ivSec('Gerät (ausgelesen)',[
  ivRow('Erreichbar',d.erreichbar?'ja'+(d.ms!=null?' · '+d.ms+' ms':''):'keine Ping-Antwort'),ivRow('Hostname',esc(d.hostname||'')),
  ivRow('Erkannter Name','<b>'+esc(d.auto_name||'')+'</b>'),ivRow('Geräte-Tipp','<b>'+esc((d.typ_tipp||[]).join(', '))+'</b>'),
  ivRow('MAC-Adresse','<span class="mono">'+esc(d.mac||'')+'</span>'+(d.mac_privat?' <span class="mu">(zufällige/private MAC)</span>':'')),ivRow('Hersteller',esc(d.hersteller||'')),
  ivRow('Betriebssystem-Tipp',esc((d.os_tipp||'')+(d.ttl?' (TTL '+d.ttl+')':''))),ivRow('Webserver',esc((d.server||[]).join(' | '))),
  ivRow('mDNS',esc((d.mdns||[]).join(', '))),ivRow('NetBIOS',esc((d.netbios||[]).join(', '))),ivRow('SNMP',kv(d.snmp)),
  ...(d.upnp||[]).map(u=>ivRow('UPnP',kv(u))),ivRow('Hinweis',esc(d.hinweis||'')),ivRow('Auslesen dauerte',d.dauer_s!=null?d.dauer_s+' s':'')])+
 (ports.length?ivSec('Offene Ports und Dienste ('+ports.length+')',ports):'<h3>Offene Ports und Dienste</h3><div class="mu">Keine der geprüften Ports offen.</div>')}
function ivLog(ip,log){const rows=(log||[]).filter(l=>l[1]===ip).slice(0,15);
 return '<div id="ivbd" data-ip="'+esc(ip)+'"></div>'+(rows.length?`<h3>Letzte Ereignisse</h3><div style="display:flex;flex-direction:column;gap:4px">${rows.map(l=>`<div class="row" style="gap:10px;font-size:14px"><span class="mono mu" style="font-size:13px">${esc(l[0])}</span><b style="color:${evc(l[3])}">${esc(l[3])}</b><span class="mu">${esc(l[4])}</span></div>`).join('')}</div>`:'')}
let BDR='tag';
function ivBandHtml(j,rng){const R=j.rows||[],big=rng==='tag',h=big?34:rng==='monat'?12:rng==='jahr'?22:24,gap=rng==='monat'?5:rng==='jahr'?10:12;
 const tabs=[['tag','Tag'],['woche','Woche'],['monat','Monat'],['jahr','Jahr']].map(t=>`<button data-act="bdtab" data-rng="${t[0]}" style="flex:1;min-height:44px;border:0;border-radius:10px;font:600 15px inherit;cursor:pointer;background:${rng===t[0]?'#2f6bff':'transparent'};color:${rng===t[0]?'#fff':'#26324d'}">${t[1]}</button>`).join('');
 const rows=R.map(r=>{const sg=(r.segs||[]).map(s=>`<div style="position:absolute;top:0;bottom:0;left:${s[0]}%;width:${s[1]}%;background:${s[2]==='unk'?'#C9D3E3':'#E5484D'}"></div>`).join('')+(r.fl!=null?`<div style="position:absolute;top:0;bottom:0;left:${r.fl}%;right:0;background:#E6EEF9"></div>`:'');
  return `<div style="display:flex;align-items:center;gap:10px"><div style="width:36px;font-size:13px;font-weight:600">${esc(r.label)}</div><div style="position:relative;flex:1;height:${h}px;border-radius:5px;background:#1E9E5A;overflow:hidden">${sg}</div><div style="width:54px;text-align:right;font-size:13px">${r.p!=null&&rng!=='monat'?String(r.p).replace('.',',')+' %':''}</div></div>`}).join('');
 const scale=big?'<div style="display:flex;gap:10px"><div style="width:36px"></div><div style="flex:1;display:flex;justify-content:space-between;font-size:11px;color:#5B6B86"><span>0</span><span>6</span><span>12</span><span>18</span><span>24 Uhr</span></div><div style="width:54px"></div></div>':'';
 const ti={tag:'Heute',woche:'Letzte 7 Tage',monat:'Dieser Monat',jahr:'Dieses Jahr'}[rng];
 return `<h3>Zeitleiste Ein / Aus</h3><div style="display:flex;gap:6px;background:#EEF3FB;padding:5px;border-radius:14px">${tabs}</div>
 <div class="row" style="justify-content:space-between;margin:10px 0 8px"><span class="mu" style="font-size:13px">${ti}</span><b style="font-size:13px">${j.outs} × aus${j.p!=null?' · '+String(j.p).replace('.',',')+' % online':''}</b></div>
 <div style="display:flex;flex-direction:column;gap:${gap}px">${rows}${scale}</div>
 <div style="display:flex;gap:14px;font-size:12px;margin-top:10px;flex-wrap:wrap"><span><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:#1E9E5A"></i> EIN</span><span><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:#E5484D"></i> AUS</span><span><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:#C9D3E3"></i> unbekannt</span><span><i style="display:inline-block;width:10px;height:10px;border-radius:3px;background:#E6EEF9;border:1px solid #cfd9ea"></i> noch offen</span></div>`}
async function ivBand(ip,rng){BDR=rng||BDR;const el=$('#ivbd');if(!el)return;try{const j=await (await fetch('/api/bands?ip='+encodeURIComponent(ip)+'&rng='+BDR)).json();if($('#ivbd')){$('#ivbd').dataset.ip=ip;$('#ivbd').innerHTML=ivBandHtml(j,BDR)}}catch(e){}}
function ackDev(ip){const d=S&&S.devices.find(x=>x.ip===ip);if(d&&d.blink){d.blink=false;try{render();renderLast()}catch(e){}fetch('/api/ack',{method:'POST',body:JSON.stringify({ip:ip}),keepalive:true})}}
function openFunk(key,live){IVK=key;const d=(FK&&FK.dev||[]).find(x=>x.key===key);if(!d)return;const t=d.typ==='wlan'?'WLAN-Netz':'Bluetooth-Gerät',tf=x=>x?ft(x):'';
 $('#ivh').textContent='Funk-Info';$('#ivb').innerHTML=`<div class="row" style="gap:10px"><span class="pill" style="background:${d.typ==='wlan'?'#2f6bff':'#7a5cff'};color:#fff">${d.typ==='wlan'?'WLAN':'BT'}</span><b style="font-size:18px">${esc(d.anzeige)}</b></div>`+
 ivSec('Gerät',[ivRow('Art',t),ivRow('Kategorie',esc(d.kat)),ivRow('MAC-Adresse','<span class="mono">'+esc(d.mac)+'</span>'),ivRow('Hersteller',esc(d.vendor||'')),ivRow('Kanal',esc(d.kanal||'')),ivRow('Verschlüsselung',esc(d.sicher||'')),ivRow('Überwacht',d.watch?'ja':'nein')])+
 (d.in_range||d.lrssi!=null?'<h3>Reichweite</h3>'+sigBar(d.in_range?d.rssi:d.lrssi,!d.in_range)+'<b>'+(d.in_range?'':'zuletzt ')+(d.in_range?d.rssi:d.lrssi)+' dBm</b>':'')+ivSec('Signal',[ivRow('Jetzt',d.in_range?'<b>'+d.rssi+' dBm</b>':'außer Reichweite'),ivRow('Entfernung (grob)',d.in_range?dist(d.rssi,d.typ):''),ivRow('Beste Stärke',d.best!=null?d.best+' dBm':''),ivRow('Gefunden von',esc(d.quelle||''))])+
 ivSec('Verlauf',[ivRow('Zuerst gesehen',esc(tf(d.first))),ivRow('Zuletzt gesehen',esc(tf(d.last)))])+
 `<div class="row" style="gap:8px;margin-top:12px"><a class="btn" style="text-decoration:none" href="/wohnung?show=${encodeURIComponent(key)}">Auf der Karte zeigen</a><button class="btn2" data-act="ivclose">Schließen</button></div>`;$('#iv').style.display='flex';if(!live)$('#iv').scrollTop=0}
async function openInfo(ip){IVK=null;ackDev(ip);const d=(S?S.devices:[]).find(x=>x.ip===ip)||{ip:ip,stat:{}};
 $('#ivh').textContent='Geräte-Info '+ip;const b=$('#ivb');
 const head=ivBase(d)+`<div class="row" style="gap:8px;margin-top:6px"><button class="btn2" data-act="ivchart" data-ip="${esc(ip)}">Verlauf (Diagramm)</button><button class="btn2" data-act="ivlog" data-ip="${esc(ip)}">Gesamtes Protokoll</button><button class="btn2" data-act="ren" data-ip="${esc(ip)}" data-n="${esc(d.name||'')}">Umbenennen</button></div>`;
 b.innerHTML=head+'<div id="ivrest" class="mu" style="margin-top:12px">Lese Netzwerk-Infos und Ports aus … (kann bis ca. 20 Sek. dauern)</div>';
 $('#iv').style.display='flex';$('#iv').scrollTop=0;
 let router='',log=[];try{router=((await (await fetch('/api/traffic')).json()).router||{}).ip||''}catch(e){}
 try{log=(await (await fetch('/api/log?ip='+encodeURIComponent(ip))).json()).log}catch(e){}
 if($('#iv').style.display==='none'||$('#ivh').textContent!=='Geräte-Info '+ip)return;
 $('#ivrest').outerHTML='<div id="ivrest">'+ivNet(d,router)+'<div id="ivscan" class="mu" style="margin-top:12px">Lese Gerät aus …</div>'+ivLog(ip,log)+'</div>';ivBand(ip);
 let sc;try{sc=await (await fetch('/api/scan?ip='+encodeURIComponent(ip))).json()}catch(e){sc={fehler:'Auslesen fehlgeschlagen: '+e}}
 if($('#ivh').textContent==='Geräte-Info '+ip&&$('#ivscan'))$('#ivscan').outerHTML='<div>'+ivScan(sc)+'</div>'}
async function sweep(){const net=(TEXT.trim().split(/[\s,;]+/)[0]||'').includes('/')?TEXT.trim().split(/[\s,;]+/)[0]:'192.168.178.0/24';
 $('#extra').innerHTML='<div class="card">Durchsuche '+esc(net)+' …</div>';const j=await (await fetch('/api/sweep?net='+encodeURIComponent(net))).json();
 if(j.fehler){$('#extra').innerHTML='<div class="card" style="color:#9b1c24">'+esc(j.fehler)+'</div>';return}
 $('#extra').innerHTML=`<div class="card"><div class="row"><h2>${j.geraete.length} Geräte gefunden</h2><button class="btn2" data-act="addfound">Alle überwachen</button><button class="lnk" style="margin-left:auto" data-act="closex">schließen</button></div>
 <table style="width:100%">${j.geraete.map(g=>`<tr><td class="mono" style="padding:5px 8px">${esc(g.ip)}</td><td>${esc(g.hostname||'')}</td><td class="mu mono">${esc(g.mac||'')}</td></tr>`).join('')}</table></div>`;window._f=j.geraete}
document.addEventListener('change',e=>{const b=e.target.closest('[data-act=fkatset]');if(b)fact({aktion:'kategorie',key:b.dataset.k,wert:b.value})});
document.addEventListener('click',async e=>{const b=e.target.closest('[data-act]');if(!b)return;const a=b.dataset.act,ip=b.dataset.ip;
 if(a==='view')setView(b.dataset.v);else if(a==='add')doAdd();else if(a==='example'){TEXT='192.168.178.60-63, 10.0.0.5';$('#ips').value=TEXT;$('#cmd').value=TEXT;refreshEntry()}
 else if(a==='scan')sweep();else if(a==='iv'){await post('/api/interval',{sec:+b.dataset.v});load()}
 else if(a==='del'){await post('/api/remove',{ip});load()}else if(a==='info')openInfo(ip);else if(a==='finfo')openFunk(b.dataset.k);else if(a==='bdtab'){const e=$('#ivbd');if(e)ivBand(e.dataset.ip,b.dataset.rng)}else if(a==='ivclose'){IVK=null;$('#iv').style.display='none'}else if(a==='ivbg'){if(e.target.id==='iv')$('#iv').style.display='none'}else if(a==='ivchart'){$('#iv').style.display='none';CD=ip;chartCtl();loadChart();$('#chartcard').scrollIntoView({behavior:'smooth'})}else if(a==='ivlog'){$('#iv').style.display='none';openLog(ip)}else if(a==='closex')$('#extra').innerHTML='';
 else if(a==='ren'){const v=prompt('Name für '+ip,b.dataset.n);if(v!==null){await post('/api/rename',{ip,name:v});load()}}
 else if(a==='clear'){if(confirm('Protokoll wirklich leeren?')){await post('/api/clearlog');load()}}
 else if(a==='addfound'){await post('/api/add',{ip:(window._f||[]).map(g=>g.ip).join(' '),name:''});$('#extra').innerHTML='';load()}
 else if(a==='nf'){NF=b.dataset.v;renderNeu()}
 else if(a==='nwatch'){await post('/api/add',{ip:ip,name:b.dataset.name});await load()}
 else if(a==='nack'){await post('/api/neu/ack',{key:b.dataset.k});loadNeu()}
 else if(a==='fkatset'){}else if(a==='fview'){FV=b.dataset.v;renderFunk()}else if(a==='fwatch'){fact({aktion:'watch',key:b.dataset.k,wert:b.dataset.w==='1'})}else if(a==='fack1'){fact({aktion:'ack',key:b.dataset.k})}else if(a==='fanon'){FANON=!FANON;renderFunk()}else if(a==='fverw'){fact({aktion:'verwerfen',key:b.dataset.k})}else if(a==='fleer'){if(confirm('Alle gefundenen Funk-Geräte und Ereignisse löschen?'))fact({aktion:'leeren'})}else if(a==='fack'){fact({aktion:'ack'})}else if(a==='fauto'){fact({aktion:'cfg',wert:{auto:!FK.cfg.auto}})}else if(a==='nackall'){await post('/api/neu/ack',{all:true});loadNeu()}
 else if(a==='rscan')rscan();else if(a==='rf'){RF=b.dataset.v;renderRange()}
 else if(a==='rsel'){if(R){R.hosts.filter(h=>h.belegt&&!(S&&S.devices.some(d=>d.ip===h.ip))).forEach(h=>RSEL.add(h.ip));renderRange()}}
 else if(a==='rclr'){RSEL=new Set();renderRange()}else if(a==='rgo')rgo()
 else if(a==='rpick'){e.stopPropagation();if(b.checked)RSEL.add(ip);else RSEL.delete(ip);renderRange()}
 else if(a==='range'){CR=b.dataset.v;chartCtl();loadChart()}
 else if(a==='chart'){CD=ip;chartCtl();loadChart();$('#chartcard').scrollIntoView({behavior:'smooth'})}
 else if(a==='openlog')openLog(ip);else if(a==='lvclose')$('#lv').style.display='none';
 else if(a==='lvbg'){if(e.target.id==='lv')$('#lv').style.display='none'}
 else if(a==='logrow'){$('#lv').style.display='none';CD=ip;chartCtl();loadChart();openInfo(ip)}
 else if(a==='router'){const v=prompt('IP des Routers (leer = automatisch erkennen):','');if(v!==null){await post('/api/router',{ip:v});}}
 else if(a==='quit'){await fetch('/api/shutdown',{method:'POST'});document.body.innerHTML='<p style="padding:30px">Programm beendet.</p>'}});
if(!/^(127\.0\.0\.1|localhost)$/.test(location.hostname))document.querySelectorAll('[data-act=quit]').forEach(e=>e.remove());
if('serviceWorker' in navigator&&location.protocol==='https:')navigator.serviceWorker.register('/sw.js').catch(()=>{});
/* ---- Einstellungen & Prioritaet (Handy/Browser) ---- */
(function(){
 var open=false,SET=null;
 function opt(v,cur,t){return '<option value="'+v+'"'+(v===cur?' selected':'')+'>'+t+'</option>'}
 async function pj(u,b){var r=await fetch(u,{method:'POST',body:JSON.stringify(b||{})});var j=await r.json();if(j.fehler){alert(j.fehler);return false}return true}
 async function draw(){
  var b=document.getElementById('setbody');
  try{SET=await (await fetch('/api/settings')).json();var st=await (await fetch('/api/state')).json()}catch(e){b.textContent='Konnte nicht laden';return}
  var h='<div class="mu" style="margin-bottom:10px">Priorität bestimmt, wie wichtig eine Meldung aufs Handy (ntfy) ist. Töne spielt das Windows-Programm, sie stellst du dort ein.</div>';
  h+='<div class="row" style="gap:10px;flex-wrap:wrap;align-items:flex-end">';
  [['interval','Prüfung alle … Sek.',SET.interval],['fails','Offline nach … Fehlern',SET.fails],['discover','Neue Geräte suchen alle … Sek.',SET.discover],['router','Router-IP',SET.router]].forEach(function(f){
   h+='<label style="display:flex;flex-direction:column;gap:4px;font-size:12px">'+f[1]+'<input id="s_'+f[0]+'" value="'+String(f[2]).replace(/"/g,'')+'" style="padding:8px;border:1px solid #DCE6F7;border-radius:10px;width:'+(f[0]==='router'?'140':'90')+'px"></label>'});
  h+='</div><div class="row" style="gap:10px;flex-wrap:wrap;align-items:flex-end;margin-top:12px">';
  h+='<label style="display:flex;flex-direction:column;gap:4px;font-size:12px">ntfy-Thema<input id="s_topic" value="'+SET.ntfy.topic.replace(/"/g,'')+'" style="padding:8px;border:1px solid #DCE6F7;border-radius:10px;width:200px"></label>';
  h+='<label style="display:flex;flex-direction:column;gap:4px;font-size:12px">ntfy-Server<input id="s_nserver" value="'+SET.ntfy.server.replace(/"/g,'')+'" style="padding:8px;border:1px solid #DCE6F7;border-radius:10px;width:200px"></label>';
  h+='<label style="display:flex;gap:8px;align-items:flex-start;font-size:14px;margin-top:12px;flex-basis:100%"><input type="checkbox" id="s_auto" style="width:22px;height:22px;margin-top:1px"'+(SET.auto_erfassen?' checked':'')+'><span>Neue Geräte, die sich im Router einwählen (WLAN/LAN), sofort auslesen und überwachen. Bluetooth zählt nicht.</span></label>';
  h+='<button class="btn2" id="s_save" type="button">Speichern</button><button class="btn2" id="s_test" type="button">Testmeldung</button></div>';
  h+='<h2 style="margin:18px 0 8px;font-size:15px">Priorität je Gerät</h2>';
  st.devices.forEach(function(d){
   h+='<div class="row" style="gap:8px;justify-content:space-between;padding:6px 0;border-top:1px solid #EEF2FA"><span>'+(d.name||d.auto||d.ip).replace(/</g,'&lt;')+' <span class="mu">'+d.ip+'</span></span><span>'
   +'<select data-ip="'+d.ip+'" data-k="prio">'+opt('hoch',d.prio,'Hoch')+opt('normal',d.prio,'Normal')+opt('niedrig',d.prio,'Niedrig')+opt('aus',d.prio,'Aus')+'</select> '
   +'<select data-ip="'+d.ip+'" data-k="ton">'+opt('an',(d.ton_online==='kein'&&d.ton_offline==='kein')?'aus':'an','Ton: an')+opt('aus',(d.ton_online==='kein'&&d.ton_offline==='kein')?'aus':'an','Ton: aus (nur Meldung)')+'</select> '
   +'<select data-ip="'+d.ip+'" data-k="meldung">'+opt('std',d.meldung,'Info: aus')+opt('ja',d.meldung,'Info: an')+opt('nein',d.meldung,'Info: aus')+'</select></span></div>'});
  if(!st.devices.length)h+='<div class="mu">Noch keine Geräte überwacht.</div>';
  b.innerHTML=h;
  document.getElementById('s_save').onclick=async function(){
   var o={router:document.getElementById('s_router').value.trim(),ntfy:{topic:document.getElementById('s_topic').value.trim(),server:document.getElementById('s_nserver').value.trim()||'https://ntfy.sh'}};
   ['interval','fails','discover'].forEach(function(k){var v=parseInt(document.getElementById('s_'+k).value,10);if(v)o[k]=v});
   o.auto_erfassen=document.getElementById('s_auto').checked;
   if(await pj('/api/settings',o))alert('Gespeichert')};
  document.getElementById('s_test').onclick=function(){pj('/api/pushtest',{})};
  b.querySelectorAll('select').forEach(function(sel){sel.onchange=function(){var o={ip:sel.dataset.ip};o[sel.dataset.k]=sel.value;pj('/api/device',o)}});
 }
 document.getElementById('setbtn').onclick=function(){open=!open;document.getElementById('setbody').style.display=open?'block':'none';this.textContent=open?'Schließen':'Öffnen';if(open)draw()};
})();

(function(){const q=new URLSearchParams(location.search);if(q.get('app')){const a=$('#appback');a.hidden=false;a.style.display='flex'}
 window.addEventListener('load',function(){setTimeout(function(){try{if(q.get('info'))openInfo(q.get('info'));else if(q.get('log'))openLog('');else if(q.get('open')==='set'){$('#setbtn').click();[100,600,1500].forEach(t=>setTimeout(()=>$('#setcard').scrollIntoView(),t))}
  if(location.hash){const h=document.querySelector(location.hash);if(h){h.scrollIntoView();if(h.focus&&h.tagName==='TEXTAREA')h.focus()}}}catch(e){}},900)})})();
spdMount($('#spdbox'));load();setInterval(load,3000);loadTraffic();setInterval(loadTraffic,3000);loadChart();setInterval(loadChart,15000);
</script></body></html>
"""


import base64
import secrets
import urllib.parse

ICON_PNG = base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAMAAAADACAYAAABS3GwHAAAG1ElEQVR4Xu3dYZLbNhCE0ciV+2zutTlOfK/4RJuiHbm4WlEEgRlgZvp7v20SgLoBUl7btz+CeXv/+Ag2JBj68f12M7zcsKWDIezYrCzF9AIQerwyuwzTCkDwccWsIrgXgOBjhHcR3ApA8GHJqwjmBSD48GRdhG+WgyX88GadMZMTwHpQQAuL02D4BCD8WMUie0MFsBgAMGI0g90FGL0xYGUki10FGLkh4KE3k5cL0HsjwFtPNi8VoOcGwExXM9pcgKsXBla5ktWmAly5IBBBa2ZPC9B6ISCaluyeFgCo7GUBWhoERHaW4cMCnP1GIItXWeYRCNKeFoDdH9UcZZoTANK+FIDdH1U9yzYnAKR9KgC7P6p7zDgnAKT9LgC7P1Tss84JAGkUANJ+FoDHH6i5Z54TANIoAKRRAEijAJB24wUYyjgBII0CQBoFgDQKAGkUANIoAKRRAEijAJD2p/TsJ/n3n/4b/fV3/+/FOf4k2NhI2FtRCjsUwMCM0B+hDGMoQKeVoacMdijARRGD/4hToR0FaJAh9JwKffga9ETm8G+yj98bJ8CBisHh0egrCvCgYvB5RzjGI9COQvh5LPqMAvxPJfyq8z0i/wikFvxnlN8NpE8Awv+L8jrIFkD5Q39GdT0kC6D6YZ9RXBe5d4BVH3LPc3amsWYlVYCZgeoJ/Jns449IpgAzwuMR+iPV5rOKRAG8wzIz+I8qz22G8gXwDMjK4M8sQqR5WuPvBHeIGIj7mDwLX1Hpr0E9whAx/Hse4/NYxyjKPgJZf2gewfLGGpwreQLwwf9iXVrrdY2gZAEsWYdotuzj91auAJa7VJXwWM7Dcn0jKFcAK5ahiaDafKyUKoDV7lQ1LFbzslrnCMoUwOpDsQpJVFbzs1rv1coUwIJVOKJTmWcLCgBpJQpgcRyr7YoW87VY99VKFGCURRgyUp33Xvofhsu2C7WMN1Mwt/lkGu+j9AUYNePDawn93v7Xe49vu/7V8VUiXwBPFsG6X8O7CKpSvwOMBswzVKNje2R9vb3RdfAcm7fUBYjKKxBe11UmW4DRXe+Id0i9ru+1HtGlLYBXEEbMGtOs+1wRcUwt0hYgmtkBmH2/qiQLYH3crwqj9X2t1yUDyQJYsg7hVavvnx0FgLSUBYiy6zGOz6KsxxUpCzBC8Tn3CrX1kSsAsEcBOkU77qONJwsKAGkUANIoAKRRAEijAJBGASCNAkAaBYA0CtAp2o8MRBtPFhQA0uQKwI8MvKa2PikLEOW4ZxyfRVmPK1IWALBCAQat3vVW3z87yQJYP+euCqH1fa3XJQPJAniwDuOZ2ferKm0BIgZg1phm3eeKiGNqkbYAo7yOe+8geF3faz2iky2AJ6+Qel1XWeoCjAbCc9cbHdsj6+vtja6D59i88R9kOLoHYyRgmcOVgXwBtnB6h2x//ZYyeI/HcvfPLn0BtrC0hCqKmeGeIft8Ur8DWMlUIEuq894rUQCLXUgtDBbztVj31UoUAOhFAXYsdsUMVObZokwBrI7j6uGwmp/Veq9WpgAbqw/FKiTRWM3Lap0jKFUAS1ZhiaLafKyUK4Dl7lQlNJbzsFzfCMoVwJpleFbIPn5vJQtgvUtlDZH1uK3XNYLb2/vHR4SBeLAOgOWLtifVefcoeQLceexYHuGy5DE+j3WMIv0Pw61wD1mkYHgEX0HpR6A773CsLELluc0gUYCNd1Bmvx9Um88qMgWYVYIq7x8rT7WZpAowuwR7PYGascs/0zPWrOQKsLIEGSiFf1P6a9Ajah9yK8V1kSzA7BfWDBTDL3sCeL6oZqQa/o3kO8Azq144V1IO/p3sI9AjtTCozfcIBdhRCYXKPFvwCHSg4iMRwf+KApyoUASCf4xHoBPZw5N9/N44AS7KcCIQ+nYUoFPEIhD86yiAgZVlIPRjKICxGWUg9HYowAQjpSDsvigApPE1KKRRAEijAJBGASCNAkAaBYA0CgBp3358v92kVwCytuxzAkAaBYA0CgBpFADSfhaAF2GouWeeEwDSKACk/S4Aj0FQsc86JwCkfSoApwCqe8w4JwCkfSkApwCqepZtTgBIe1oATgFUc5RpTgBIOywApwCqeJXllycAJUB2ZxnmEQjSTgtw1iAgqpbsnhZg03IhIJLWzDYVgBIgk9bwb5oLQAmQwZXwXy4AJUBkV8PfVQBKgIh6wt9dAEqASHrDP1QASoAIRsI/XABKgJVGw78x/XdB394/PlYuCDRYBP/u0tegZywHBjxjnTHTE2CP0wCWrIN/51aAO4qAEV7Bn1YAioAe3sGfXgCKgBazgr+sALwn4NHs0O+5vwNcxTtDbSvD/sx/+/UewIYiu6UAAAAASUVORK5CYII=")
MANIFEST = json.dumps({"name": "IP Monitor", "short_name": "IP Monitor", "start_url": "/", "display": "standalone",
                       "background_color": "#f3f7fd", "theme_color": "#2f6bff",
                       "icons": [{"src": "/icon.png", "sizes": "192x192", "type": "image/png", "purpose": "any"}]})
SW_JS = "self.addEventListener('install',e=>self.skipWaiting());self.addEventListener('fetch',e=>{});"
PAGE_CSS = ("body{margin:0;min-height:100vh;display:flex;align-items:center;justify-content:center;background:linear-gradient("
            "160deg,#eaf1ff,#fff);font-family:'Segoe UI',system-ui,sans-serif;color:#0f1f3d}.b{background:#fff;border-radius:22px;"
            "padding:34px;width:min(92vw,380px);box-shadow:0 20px 60px rgba(47,107,255,.18)}h1{margin:0 0 6px;font-size:24px}"
            "p{color:#5b6b86;margin:0 0 18px;line-height:1.5}input{width:100%;box-sizing:border-box;font-size:18px;padding:14px;"
            "border:2px solid #d6e2f8;border-radius:12px;margin-bottom:14px}button{width:100%;font-size:17px;font-weight:700;"
            "padding:14px;border:0;border-radius:12px;background:#2f6bff;color:#fff;cursor:pointer}.e{color:#c02a35;min-height:20px}")
FAILS = {}


# ---------------------------------------------------------------- PC aufwecken (Wake-on-LAN / WLAN)
def norm_mac(mac):
    h = re.sub(r"[\s:.\-]", "", str(mac or "")).upper()
    if not re.fullmatch(r"[0-9A-F]{12}", h) or h in ("0" * 12, "F" * 12):
        return ""
    return ":".join(h[i:i + 2] for i in range(0, 12, 2))


def wol_send(mac, ip=""):
    """Magic Packet ins eigene Netz senden (mehrfach, Port 9 und 7)."""
    packet = b"\xff" * 6 + bytes.fromhex(mac.replace(":", "")) * 16
    targets = ["255.255.255.255"]
    for a in (ip, my_ip()):
        if a and a.count(".") == 3 and not a.startswith("127."):
            targets.append(a.rsplit(".", 1)[0] + ".255")
    sent = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
        s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
        for _ in range(3):
            for t in dict.fromkeys(targets):
                for port in (9, 7):
                    try:
                        s.sendto(packet, (t, port))
                        sent += 1
                    except OSError:
                        pass
    if not sent:
        raise RuntimeError("Aufweckpaket konnte nicht gesendet werden")


WOL_SEEN = {}       # mac -> Zeitpunkt, an dem der PC zuletzt erreichbar war
WOL_PORTS = (8770, 445, 135, 139, 3389, 5985, 80)


def erreichbar(ip):
    """(ms, Methode) - Ping, sonst offene Windows-Ports (Windows sperrt Ping oft per Firewall)."""
    m = quick_ping(ip)
    if m is not None:
        return m, "Ping"

    def tcp(port):
        t0 = time.time()
        try:
            with socket.create_connection((ip, port), 0.7):
                return port, (time.time() - t0) * 1000
        except ConnectionRefusedError:
            return port, (time.time() - t0) * 1000     # Rechner antwortet (Port zu) = er laeuft
        except OSError:
            return None
    with cf.ThreadPoolExecutor(len(WOL_PORTS)) as ex:
        for r in ex.map(tcp, WOL_PORTS):
            if r:
                return round(r[1], 1), "Port %d" % r[0]
    return None, ""


def wol_list():
    with LOCK:
        pcs = [dict(p) for p in cfg.get("wol", [])]
        ctl = [dict(p) for p in cfg.get("pcs_ctl", [])]
        stat = {d["ip"]: dict(state.get(d["ip"], {})) for d in cfg["devices"]}
    with cf.ThreadPoolExecutor(8) as ex:
        rs = list(ex.map(lambda p: erreichbar(p["ip"]) if p.get("ip") else (None, ""), pcs))
        steu = list(ex.map(lambda p: next((pcs_call(c["id"], "/api/status", timeout=2) for c in ctl if c["ip"] == p.get("ip")), None) if p.get("ip") else None, pcs))
    now = time.time()
    for p, (m, how), st in zip(pcs, rs, steu):
        if not p.get("ip"):
            p["status"] = ""
            continue
        p["status"] = "EIN" if m is not None else "AUS"
        p["ms"], p["wie"] = m, how
        if m is not None:
            WOL_SEEN[p["mac"]] = now
        z = WOL_SEEN.get(p["mac"])
        p["zuletzt"] = fmt(z) if z else ""
        s = stat.get(p["ip"]) or {}
        if s.get("since"):
            p["dauer"] = dur_txt(now - s["since"])
            p["dauer_status"] = s.get("status")
        if st and not st.get("fehler") and st.get("cpu"):
            p["pc"] = {"cpu": st["cpu"].get("last"), "temp": st["cpu"].get("temp"), "ram": st.get("ram", {}).get("prozent"),
                       "gpu": (st.get("gpu") or {}).get("temp")}
    return pcs


def wol_gefunden():
    """Geraete im Netz mit MAC (automatisch erkannt) fuer die Auswahl 'PC aufwecken'."""
    with LOCK:
        have = {p["mac"] for p in cfg.get("wol", [])}
        namen = {d["ip"]: d.get("name", "") for d in cfg["devices"]}
        devs = [dict(e) for e in REG["devs"].values() if e.get("mac") and norm_mac(e["mac"]) not in have]
    for e in devs:
        e["mac"] = norm_mac(e["mac"])
    with cf.ThreadPoolExecutor(12) as ex:
        ms = list(ex.map(lambda e: quick_ping(e["ip"]), devs))
    out = []
    for e, m in zip(devs, ms):
        nm = namen.get(e["ip"]) or e.get("name") or ""
        sc = e.get("scan") or {}
        pc = bool(re.search(r"desktop|laptop|notebook|\bpc\b|win|computer", nm + " " + " ".join(map(str, sc.get("typ", []))), re.I)) \
            or any(x in sc.get("ports", []) for x in ("3389", "445", "135"))
        out.append({"name": nm or e["ip"], "ip": e["ip"], "mac": e["mac"], "online": m is not None, "pc": pc})
    out.sort(key=lambda x: (x["online"], not x["pc"], x["name"].lower()))   # ausgeschaltete PCs zuerst
    return out


def wol_action(b):
    akt = str(b.get("aktion", ""))
    if akt == "add":
        ip = str(b.get("ip", "")).strip()
        ip = str(ipaddress.IPv4Address(ip)) if ip else ""
        mac = norm_mac(b.get("mac")) or (norm_mac(arp_table().get(ip)) if ip and not str(b.get("mac", "")).strip() else "")
        if not mac:
            raise RuntimeError("Bitte eine gültige MAC-Adresse eintragen, z. B. AA:BB:CC:DD:EE:FF")
        with LOCK:
            pcs = [p for p in cfg.get("wol", []) if p["mac"] != mac]
            pcs.append({"name": str(b.get("name", "")).strip()[:40] or "PC", "mac": mac, "ip": ip})
            cfg["wol"] = pcs[-30:]
            save_cfg()
        return
    mac = norm_mac(b.get("mac"))
    with LOCK:
        pc = next((dict(p) for p in cfg.get("wol", []) if p["mac"] == mac), None)
    if not pc:
        raise RuntimeError("PC nicht gefunden")
    if akt == "wake":
        wol_send(pc["mac"], pc.get("ip", ""))
    elif akt == "del":
        with LOCK:
            cfg["wol"] = [p for p in cfg.get("wol", []) if p["mac"] != mac]
            save_cfg()
    else:
        raise RuntimeError("Unbekannte Aktion")


# ---------------------------------------------------------------- PC Steuerung (zweites Programm auf dem PC)
PCS_PFADE = ("/api/bildschirm", "/api/status", "/api/verlauf", "/api/prozesse", "/api/aufloesung", "/api/befehl", "/api/luefter", "/api/schwellen")
PCS_WARN = {}       # id -> {key: text}  (zuletzt gemeldete Warnungen)


def pcs_liste():
    with LOCK:
        pcs = [dict(p) for p in cfg.get("pcs_ctl", [])]
    for p in pcs:
        p.pop("code", None)
    return pcs


def pcs_call(pid, pfad, body=None, timeout=6):
    with LOCK:
        pc = next((dict(p) for p in cfg.get("pcs_ctl", []) if p["id"] == pid), None)
    if not pc:
        return {"fehler": "PC nicht gefunden"}
    if pfad not in PCS_PFADE:
        return {"fehler": "Nicht erlaubt"}
    req = urllib.request.Request("http://%s:%d%s" % (pc["ip"], (8770 if int(pc.get("port", 8770)) == 8767 else int(pc.get("port", 8770))), pfad),
                                 data=json.dumps(body).encode("utf-8") if body is not None else None,
                                 headers={"X-Token": pc.get("code", ""), "Content-Type": "application/json"},
                                 method="POST" if body is not None else "GET")
    try:
        return json.loads(urllib.request.urlopen(req, timeout=timeout).read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            j = json.loads(e.read().decode("utf-8"))
            return {"fehler": j.get("fehler") or "Fehler %d" % e.code}
        except Exception:
            return {"fehler": "Fehler %d" % e.code}
    except Exception:
        return {"fehler": "PC Steuerung antwortet nicht. Läuft der PC und das Programm „PC Steuerung“?"}


def pcs_action(b):
    akt = str(b.get("aktion", ""))
    if akt == "add":
        ip = str(ipaddress.IPv4Address(str(b.get("ip", "")).strip()))
        port = int(b.get("port") or 8770)
        port = 8770 if port == 8767 else port
        code = str(b.get("code", "")).strip()
        if not code:
            raise RuntimeError("Bitte den Zugangscode eintragen (am PC: Startmenü → „PC Steuerung Zugangscode“)")
        if not 1 <= port <= 65535:
            raise RuntimeError("Ungültiger Anschluss")
        with LOCK:
            pcs = [p for p in cfg.get("pcs_ctl", []) if p["ip"] != ip]
            pcs.append({"id": secrets.token_hex(4), "name": str(b.get("name", "")).strip()[:40] or "PC", "ip": ip, "port": port, "code": code})
            cfg["pcs_ctl"] = pcs[-10:]
            save_cfg()
        return
    if akt == "koppeln":
        return pcs_koppeln(b.get("ip", ""), str(b.get("name", "")))
    pid = str(b.get("id", ""))
    if akt == "del":
        with LOCK:
            cfg["pcs_ctl"] = [p for p in cfg.get("pcs_ctl", []) if p["id"] != pid]
            save_cfg()
        return
    raise RuntimeError("Unbekannte Aktion")


def pcs_suchen():
    """Sucht im Netz nach PCs, auf denen das Programm PC Steuerung laeuft (Antwort auf /api/ping)."""
    with LOCK:
        ips = {d["ip"] for d in cfg["devices"]} | {e.get("ip") for e in REG["devs"].values() if e.get("ip")}
        schon = {p["ip"] for p in cfg.get("pcs_ctl", [])}
    ips = sorted(i for i in ips if i and i not in schon)

    def probe(ip):
        try:
            j = json.loads(urllib.request.urlopen("http://%s:8770/api/ping" % ip, timeout=1.5).read().decode("utf-8"))
            return {"ip": ip, "name": str(j.get("name", ""))[:40]} if j.get("pc_steuerung") else None
        except Exception:
            return None
    with cf.ThreadPoolExecutor(24) as ex:
        return [x for x in ex.map(probe, ips) if x]


def pcs_koppeln(ip, name=""):
    """Fragt am PC nach (Ja/Nein-Fenster). Bei Ja kommt der Zugangscode zurueck und wird gespeichert."""
    ip = str(ipaddress.IPv4Address(str(ip).strip()))
    req = urllib.request.Request("http://%s:8770/api/koppeln" % ip, data=b"{}", method="POST", headers={"Content-Type": "application/json"})
    try:
        j = json.loads(urllib.request.urlopen(req, timeout=75).read().decode("utf-8"))
    except urllib.error.HTTPError as e:
        try:
            raise RuntimeError(json.loads(e.read().decode("utf-8")).get("fehler") or "Abgelehnt")
        except ValueError:
            raise RuntimeError("Abgelehnt")
    except Exception:
        raise RuntimeError("PC antwortet nicht")
    with LOCK:
        pcs = [p for p in cfg.get("pcs_ctl", []) if p["ip"] != ip]
        pcs.append({"id": secrets.token_hex(4), "name": (name or j.get("name") or "PC")[:40], "ip": ip, "port": int(j.get("port", 8770)), "code": j["token"]})
        cfg["pcs_ctl"] = pcs[-10:]
        save_cfg()


PCS_AUTO = {}       # ip -> Zeitpunkt des letzten Kopplungsversuchs


def pcs_auto():
    """Gefundene PCs mit PC Steuerung automatisch koppeln (neue PC-Steuerung-Version fragt im Heimnetz nicht mehr nach)."""
    try:
        for f in pcs_suchen():
            if time.time() - PCS_AUTO.get(f["ip"], 0) < 600:
                continue
            PCS_AUTO[f["ip"]] = time.time()
            try:
                pcs_koppeln(f["ip"], f["name"])
                add_log(f["ip"], f["name"], "PC Steuerung", "automatisch verbunden")
            except Exception:
                pass
    except Exception:
        pass


def pcs_loop():
    """Fragt alle 30 s die PCs ab und meldet neue Warnungen (Ueberhitzung, volle Platte, Luefter steht) per Push."""
    n = 0
    STOP.wait(8)
    while not STOP.is_set():
        if n % 2 == 0:
            pcs_auto()
        n += 1
        if STOP.wait(30):
            break
        with LOCK:
            pcs = [dict(p) for p in cfg.get("pcs_ctl", [])]
        for p in pcs:
            st = pcs_call(p["id"], "/api/status", timeout=5)
            if st.get("fehler") or "warnungen" not in st:
                continue
            neu = {w["key"]: w["text"] for w in st["warnungen"]}
            alt = PCS_WARN.get(p["id"], {})
            for k, t in neu.items():
                if k not in alt:
                    add_log(p["ip"], p["name"], "WARNUNG", t)
                    threading.Thread(target=push_event, daemon=True, args=("PC Warnung: " + p["name"], t, "hoch", "warning")).start()
            PCS_WARN[p["id"]] = neu


PCSTEUERUNG_HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PC Steuerung</title><style>
*{box-sizing:border-box}body{margin:0;background:#EEF2FA;color:#14213D;font-family:Segoe UI,Roboto,sans-serif;font-size:13px}
main{max-width:640px;margin:0 auto;padding:10px}h1{font-size:19px;margin:4px 0 8px}h2{font-size:14px;margin:0 0 6px}
.c{background:#fff;border-radius:14px;padding:10px 12px;margin-bottom:8px;box-shadow:0 1px 8px rgba(20,33,61,.08)}
a.zur{color:#2F6BFF;font-weight:700;text-decoration:none}input,select{width:100%;min-height:36px;border:1px solid #DCE6F7;border-radius:10px;padding:0 10px;font-size:14px;margin-bottom:6px;background:#fff}
button{min-height:36px;border:0;border-radius:10px;padding:0 12px;font-size:13px;font-weight:700;background:#2F6BFF;color:#fff}
button.w{background:#E8EEFB;color:#14213D}button.r{background:#E5484D}button.on{background:#14213D;color:#fff}
.g{display:grid;grid-template-columns:repeat(auto-fit,minmax(110px,1fr));gap:6px}.k{background:#F4F7FD;border-radius:10px;padding:8px}.k b{display:block;font-size:18px}.k span{font-size:12px;color:#51607E}
.s{font-size:12px;color:#51607E}.row{display:flex;justify-content:space-between;gap:8px;padding:4px 0;border-bottom:1px solid #EEF2FA;font-size:13px}
.bar{height:10px;border-radius:6px;background:#E3EAF6;overflow:hidden;margin:4px 0 8px}.bar i{display:block;height:100%;background:#2F6BFF}
.warn{background:#FFF1F1;border:1px solid #F3B4B6;border-radius:14px;padding:10px;margin-bottom:8px;font-weight:700;color:#9B1C1F}
#msg{font-weight:700;min-height:22px;margin-bottom:8px}.bt{display:flex;flex-wrap:wrap;gap:8px}.chips button{margin:0 6px 6px 0}canvas{width:100%;height:90px;background:#F4F7FD;border-radius:10px}
.cv{display:grid;grid-template-columns:1fr 1fr;gap:6px}</style></head><body><main>
<a class="zur" href="/m">‹ Zurück</a><h1>PC Steuerung</h1><div id="msg" role="status"></div><div class="chips" id="chips"></div>
<div id="gef"></div><div id="main"></div>
<div class="c"><h2>PC hinzufügen</h2><div class="s" style="margin-bottom:8px">Auf dem PC im Startmenü „PC Steuerung Zugangscode“ öffnen. Dort stehen IP-Adresse und Code.</div>
<input id="nm" placeholder="Name, z. B. Haupt-PC"><input id="ip" placeholder="IP-Adresse des PCs"><input id="pt" placeholder="Anschluss (Port), meist 8770" value="8770"><input id="cd" placeholder="Zugangscode" autocomplete="off"><button id="add">Speichern</button></div>
</main><script>
const $=s=>document.querySelector(s),esc=t=>String(t==null?'':t).replace(/[&<>"]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;'}[c]));
let PCS=[],SEL=localStorage.getItem('pcsel')||'',ST=null,TM=null,BUSY=false,EDIT=false;
function msg(t,bad){const m=$('#msg');m.textContent=t||'';m.style.color=bad?'#9B1C1F':'#16794C';if(t)setTimeout(()=>{if(m.textContent===t)m.textContent=''},6000)}
async function api(path,body){try{const r=await fetch('/api/pcs/call',{method:'POST',body:JSON.stringify({id:SEL,pfad:path,body:body===undefined?null:body})});const j=await r.json();return j}catch(e){return{fehler:'Keine Verbindung zum Server'}}}
function gb(b){return b>=1e12?(b/1e12).toFixed(1)+' TB':(b/1e9).toFixed(b>=1e11?0:1)+' GB'}
function sp(b){return b>=1e6?(b/1e6).toFixed(1)+' MB/s':(b/1e3).toFixed(0)+' kB/s'}
function t(v){return v==null?'–':Math.round(v)+' °C'}
async function suche(){const g=$('#gef');g.innerHTML='<div class="c s">Suche im Netz nach PCs mit „PC Steuerung“ …</div>';let j={};try{j=await (await fetch('/api/pcs/suchen')).json()}catch(e){}
 const L=j.gefunden||[];g.innerHTML=L.length?`<div class="c"><h2>Im Netz gefunden</h2><div class="s" style="margin-bottom:8px">Auf dem PC erscheint eine Rückfrage. Dort „Ja“ antippen, dann richtet sich alles selbst ein. Kein Code nötig.</div>`+L.map(x=>`<div class="row"><span>${esc(x.name||x.ip)} <span class="s">${esc(x.ip)}</span></span><button data-kop="${esc(x.ip)}" data-n="${esc(x.name)}" style="min-height:36px">Verbinden</button></div>`).join('')+'</div>':'<div class="c s">Kein neuer PC mit „PC Steuerung“ gefunden. <button class="w" id="neusuche" style="min-height:36px;margin-left:6px">Neu suchen</button></div>'}
document.addEventListener('click',async e=>{const b=e.target.closest('button');if(!b)return;if(b.id==='neusuche')return suche();if(b.dataset.kop){msg('Bitte am PC die Rückfrage bestätigen …');b.disabled=true;const r=await fetch('/api/pcs',{method:'POST',body:JSON.stringify({aktion:'koppeln',ip:b.dataset.kop,name:b.dataset.n})});const j=await r.json().catch(()=>({fehler:'Keine Antwort'}));if(j.fehler){b.disabled=false;return msg(j.fehler,1)}msg('Verbunden');await loadPcs();suche()}});
async function loadPcs(){const r=await fetch('/api/pcs');const j=await r.json();PCS=j.pcs||[];if(!PCS.find(p=>p.id===SEL))SEL=PCS[0]?PCS[0].id:'';chips();poll()}
function chips(){$('#chips').innerHTML=PCS.map(p=>`<button class="${p.id===SEL?'on':'w'}" data-id="${p.id}">${esc(p.name)}</button>`).join('')+(PCS.length?'':'<div class="c s">Noch kein PC. Unten hinzufügen.</div>')}
$('#chips').onclick=e=>{const b=e.target.closest('button');if(!b)return;SEL=b.dataset.id;localStorage.setItem('pcsel',SEL);ST=null;chips();poll()};
$('#add').onclick=async()=>{const r=await fetch('/api/pcs',{method:'POST',body:JSON.stringify({aktion:'add',name:$('#nm').value,ip:$('#ip').value,port:$('#pt').value,code:$('#cd').value})});const j=await r.json();if(j.fehler)return msg(j.fehler,1);$('#cd').value='';msg('Gespeichert');loadPcs()};
async function poll(){clearTimeout(TM);if(!SEL){$('#main').innerHTML='';return}
 if(!EDIT&&!BUSY){const s=await api('/api/status');if(s.fehler){ST=null;$('#main').innerHTML=`<div class="c"><b>${esc(s.fehler)}</b><div class="s" style="margin-top:6px">Zum Aufwecken: Menü → PC aufwecken.</div><div style="margin-top:10px"><button class="w r" id="del">PC entfernen</button></div></div>`;$('#del').onclick=async()=>{if(confirm('PC aus der Liste entfernen?')){await fetch('/api/pcs',{method:'POST',body:JSON.stringify({aktion:'del',id:SEL})});SEL='';loadPcs()}}}
 else{ST=s;draw()}}
 TM=setTimeout(poll,4000)}
function draw(){const s=ST;let h='';
 if(BSONLY){$('#main').innerHTML=bsCard();return}
 (s.warnungen||[]).forEach(w=>h+=`<div class="warn">⚠ ${esc(w.text)}</div>`);
 h+=`<div class="c"><h2>${esc(s.name)}</h2><div class="g"><div class="k"><b>${Math.round(s.cpu.last)} %</b><span>Prozessor${s.cpu.temp!=null?' · '+t(s.cpu.temp):''}</span></div><div class="k"><b>${Math.round(s.ram.prozent)} %</b><span>Arbeitsspeicher</span></div><div class="k"><b>${t(s.gpu.temp)}</b><span>Grafikkarte</span></div><div class="k"><b>${sp(s.netz.down)}</b><span>Download · Upload ${sp(s.netz.up)}</span></div></div>
 <div class="s" style="margin-top:8px">Läuft seit ${new Date(s.start*1000).toLocaleString('de-DE')}${s.akku?' · Akku '+s.akku.prozent+' %':''}</div>
 ${!s.sensoren?`<div class="s" style="margin-top:6px">Temperaturen und Lüfter sind nicht verfügbar${s.admin?'':' (Programm läuft nicht als Administrator)'}. ${esc(s.sensor_fehler||'')}</div>`:''}</div>`;
 h+=`<div class="c"><h2>Verlauf (letzte Stunde)</h2><canvas id="cv" width="640" height="240"></canvas><div class="s">Blau: Prozessor · Grün: Arbeitsspeicher · Rot: Prozessor-Temperatur</div></div>`;
 if(s.temps.length||s.luefter.length){h+=`<div class="c"><h2>Temperaturen und Lüfter</h2>`+s.temps.slice(0,14).map(x=>`<div class="row"><span>${esc(x.hw)} · ${esc(x.name)}</span><b>${Math.round(x.wert)} °C</b></div>`).join('')+s.luefter.map(x=>`<div class="row"><span>${esc(x.name)}</span><b>${Math.round(x.wert)} U/min</b></div>`).join('')+'</div>'}
 if(s.steuer.length){h+=`<div class="c"><h2>Lüftersteuerung</h2><div class="s" style="margin-bottom:8px">Auto = Mainboard regelt selbst. Fest = feste Drehzahl in Prozent. Kurve = je nach Temperatur. Ab ${s.schwellen.notfall_temp} °C laufen alle Lüfter sicherheitshalber auf 100 %. Mindestens 20 %.</div>`+s.steuer.map((c,i)=>`<div class="k" style="margin-bottom:8px" data-i="${i}"><b style="font-size:16px">${esc(c.hw)} · ${esc(c.name)} (${Math.round(c.prozent)} %)</b>
  <div class="bt" style="margin:8px 0">${['auto','fest','kurve'].map(m=>`<button class="${c.modus===m?'on':'w'}" data-m="${m}" data-i="${i}">${{auto:'Auto',fest:'Fest',kurve:'Kurve'}[m]}</button>`).join('')}</div>
  ${c.modus==='fest'?`<input type="range" min="20" max="100" value="${c.fest}" data-fest="${i}"><div class="s">Aktuell eingestellt: ${c.fest} %</div>`:''}
  ${c.modus==='kurve'?`<select data-q="${i}">${['cpu','gpu','max'].map(q=>`<option value="${q}" ${c.quelle===q?'selected':''}>${{cpu:'nach Prozessor-Temperatur',gpu:'nach Grafikkarten-Temperatur',max:'nach der höheren Temperatur'}[q]}</option>`).join('')}</select><div class="cv">${c.kurve.map((p,j)=>`<input data-kt="${i}-${j}" value="${p[0]}" inputmode="numeric" aria-label="Temperatur ${j+1}"><input data-kp="${i}-${j}" value="${p[1]}" inputmode="numeric" aria-label="Prozent ${j+1}">`).join('')}</div><div class="s">Links Temperatur in °C, rechts Lüfter in %</div><button data-save="${i}" style="margin-top:8px">Kurve speichern</button>`:''}</div>`).join('')+'</div>'}
 h+=`<div class="c"><h2>Laufwerke</h2>`+s.platten.filter(d=>d.gesamt>5e8).map(d=>`<div class="row"><span>${esc(d.name)}</span><span>${gb(d.frei)} frei von ${gb(d.gesamt)}</span></div><div class="bar"><i style="width:${d.prozent}%;${d.prozent>92?'background:#E5484D':''}"></i></div>`).join('')+'</div>';
 h+=`<div class="c"><h2>Fernbefehle</h2><div class="bt"><button class="r" data-b="herunterfahren">Herunterfahren</button><button class="r" data-b="neustart">Neustart</button><button class="w" data-b="ruhezustand">Ruhezustand</button><button class="w" data-b="standby">Standby</button><button class="w" data-b="sperren">Sperren</button><button class="w" data-b="bildschirm_aus">Bildschirm aus</button><button class="w" data-b="abbrechen">Abbrechen</button></div>
 <div class="s" style="margin:8px 0">Herunterfahren und Neustart starten nach 30 Sekunden; mit „Abbrechen“ lässt es sich noch stoppen.</div><div class="bt"><button class="w" data-b="leiser">Leiser</button><button class="w" data-b="stumm">Stumm</button><button class="w" data-b="lauter">Lauter</button></div></div>`;
 if(s.programme.length)h+=`<div class="c"><h2>Programme starten</h2><div class="bt">`+s.programme.map(p=>`<button class="w" data-start="${p.i}">${esc(p.name)}</button>`).join('')+`</div></div>`;
 h+=bsCard();
 h+=`<div class="c"><h2>Bildschirmauflösung</h2><div class="s" style="margin-bottom:8px">Mit dem virtuellen Bildschirm kannst du die Auflösung an dein Fenster anpassen (z. B. für Chrome Remote Desktop im Vollbild).</div><button class="w" id="resl">Auflösungen laden</button><div id="resbox"></div></div>
 <div class="c"><h2>Programme auf dem PC</h2><button class="w" id="procs">Laufende Programme anzeigen</button><div id="pbox"></div></div>
 <div class="c"><h2>Warnschwellen</h2><div class="s" style="margin-bottom:8px">Warnung aufs Handy, wenn …</div>`+[['cpu_temp','Prozessor heißer als (°C)'],['gpu_temp','Grafikkarte heißer als (°C)'],['ram_prozent','Arbeitsspeicher voller als (%)'],['platte_frei_prozent','Laufwerk weniger frei als (%)'],['notfall_temp','Notfall: alle Lüfter 100 % ab (°C)']].map(([k,l])=>`<div class="s">${l}</div><input data-sw="${k}" value="${s.schwellen[k]}" inputmode="numeric">`).join('')+`<button id="swsave">Speichern</button></div>`;
 const keep=document.activeElement&&document.activeElement.dataset?document.activeElement:null;$('#main').innerHTML=h;drawCv()}

const BSONLY=new URLSearchParams(location.search).get('bs')==='1';let BSJ=null,BSN=2;
function bsCard(){const b=BSJ||{};const run=b.phase==='laeuft';
 let h=`<div class="c"><h2>Virtueller Bildschirm: Auto-Optimierung</h2><div class="s" style="margin-bottom:8px">Der Assistent erkennt die Grafikkarte, stellt Anzahl der Monitore und 60 Hz passend ein, misst vorher und nachher die Auslastung und fragt dann: behalten oder rückgängig. Ohne Antwort in 60 Sekunden wird alles automatisch zurückgesetzt.</div>`;
 if(b.vdd===false)h+=`<div class="warn">Virtual Display Driver nicht gefunden. Bitte zuerst den Treiber installieren.</div>`;
 h+=`<div class="bt" style="margin-bottom:8px">${[1,2].map(n=>`<button class="${BSN===n?'on':'w'}" data-bsn="${n}">${n} Monitor${n>1?'e':''}</button>`).join('')}</div><button id="bsgo" ${run||b.phase==='warten'||b.vdd===false?'disabled':''}>${run?'Läuft …':'Optimieren'}</button>`;
 if(b.text)h+=`<div class="s" style="margin-top:8px"><b>${esc(b.text)}</b></div>`;
 (b.bericht||[]).forEach(x=>h+=`<div class="row"><span>${esc(x)}</span></div>`);
 return h+'</div>'}
function bsDlg(){let d=$('#bsdlg');const b=BSJ||{};if(b.phase!=='warten'){if(d)d.remove();return}
 if(!d){d=document.createElement('div');d.id='bsdlg';d.style.cssText='position:fixed;inset:0;background:rgba(20,33,61,.55);display:flex;align-items:center;justify-content:center;z-index:99;padding:16px';document.body.appendChild(d)}
 d.innerHTML=`<div class="c" style="max-width:420px;width:100%;padding:18px;text-align:center"><h2 style="font-size:17px">Läuft der Bildschirm jetzt besser?</h2><div class="s" style="margin:8px 0 12px">Neue Einstellungen aktiv. Ohne Antwort geht es in <b style="font-size:20px">${b.rest}</b> Sekunden automatisch zurück.</div><div class="bt" style="justify-content:center"><button id="bsok">Behalten</button><button class="w r" id="bsno">Rückgängig</button></div></div>`}
async function bsPoll(){if(!SEL&&!window.LOCALPC)return;const j=await api('/api/bildschirm');if(!j.fehler){const alt=BSJ&&BSJ.phase;BSJ=j;bsDlg();if(alt!==j.phase&&ST&&!EDIT)draw()}}
setInterval(bsPoll,1500);
document.addEventListener('click',async e=>{const b=e.target.closest('button');if(!b)return;
 if(b.dataset.bsn){BSN=+b.dataset.bsn;if(ST||BSONLY)draw();return}
 if(b.id==='bsgo'){const j=await api('/api/bildschirm',{aktion:'start',anzahl:BSN});j.fehler?msg(j.fehler,1):bsPoll()}
 if(b.id==='bsok'||b.id==='bsno'){const j=await api('/api/bildschirm',{aktion:b.id==='bsok'?'behalten':'zurueck'});j.fehler?msg(j.fehler,1):bsPoll()}});
async function drawCv(){const cv=$('#cv');if(!cv)return;const j=await api('/api/verlauf');if(!j.punkte||!cv.isConnected)return;const P=j.punkte,c=cv.getContext('2d');c.clearRect(0,0,640,240);if(P.length<2)return;
 const line=(i,col,max)=>{c.beginPath();c.strokeStyle=col;c.lineWidth=3;let st=false;P.forEach((p,k)=>{if(p[i]==null)return;const x=k/(P.length-1)*640,y=236-Math.min(1,p[i]/max)*228;st?c.lineTo(x,y):(c.moveTo(x,y),st=true)});c.stroke()};line(1,'#2F6BFF',100);line(2,'#16A34A',100);line(3,'#E5484D',100)}
document.addEventListener('click',async e=>{const b=e.target.closest('button');if(!b||!SEL)return;
 if(b.dataset.b){const n=b.textContent;if(!confirm(n+' – wirklich?'))return;const j=await api('/api/befehl',{aktion:b.dataset.b,verzoegerung:30});j.fehler?msg(j.fehler,1):msg(j.text||'Erledigt')}
 else if(b.dataset.start){const j=await api('/api/befehl',{aktion:'start',index:+b.dataset.start});j.fehler?msg(j.fehler,1):msg(j.text)}
 else if(b.dataset.m){const c=ST.steuer[+b.dataset.i];const j=await api('/api/luefter',{id:c.id,modus:b.dataset.m,fest:c.fest,quelle:c.quelle,kurve:c.kurve});if(j.fehler)return msg(j.fehler,1);c.modus=b.dataset.m;draw()}
 else if(b.dataset.save){const i=+b.dataset.save,c=ST.steuer[i],k=[...document.querySelectorAll(`[data-kt^="${i}-"]`)].map((el,j)=>[+el.value,+document.querySelector(`[data-kp="${i}-${j}"]`).value]);const j=await api('/api/luefter',{id:c.id,modus:'kurve',quelle:document.querySelector(`[data-q="${i}"]`).value,kurve:k,fest:c.fest});j.fehler?msg(j.fehler,1):msg('Kurve gespeichert');EDIT=false}
 else if(b.id==='swsave'){const o={};document.querySelectorAll('[data-sw]').forEach(el=>o[el.dataset.sw]=+el.value);const j=await api('/api/schwellen',o);j.fehler?msg(j.fehler,1):msg('Gespeichert')}
 else if(b.id==='procs'){BUSY=true;const j=await api('/api/prozesse');BUSY=false;if(j.fehler)return msg(j.fehler,1);$('#pbox').innerHTML=j.liste.map(p=>`<div class="row"><span>${esc(p.name)} <span class="s">${gb(p.ram)}</span></span>${p.geschuetzt?'':`<button class="w r" data-kill="${p.pid}" style="min-height:34px">Beenden</button>`}</div>`).join('')}
 else if(b.dataset.kill){if(!confirm('Programm beenden? Nicht gespeicherte Daten gehen verloren.'))return;const j=await api('/api/befehl',{aktion:'beenden',pid:+b.dataset.kill});j.fehler?msg(j.fehler,1):(msg(j.text),b.closest('.row').remove())}
 else if(b.id==='resl'){const j=await api('/api/aufloesung');if(j.fehler)return msg(j.fehler,1);const seen=new Set(),o=j.modi.filter(m=>{const k=m[0]+'x'+m[1];if(seen.has(k))return false;seen.add(k);return true});$('#resbox').innerHTML=`<div class="s" style="margin:8px 0">Jetzt: ${j.aktuell[0]}×${j.aktuell[1]}</div><select id="ressel">${o.map(m=>`<option value="${m[0]}x${m[1]}x${m[2]}">${m[0]} × ${m[1]} (${m[2]} Hz)</option>`).join('')}</select><button id="resset">Auflösung setzen</button><div class="s" style="margin-top:6px">Fehlt deine Größe, muss sie beim virtuellen Bildschirm in <b>C:\\VirtualDisplayDriver\\vdd_settings.xml</b> ergänzt werden.</div>`;BUSY=true}
 else if(b.id==='resset'){const [w,h,f]=$('#ressel').value.split('x').map(Number);const j=await api('/api/aufloesung',{breite:w,hoehe:h,hz:f});j.fehler?msg(j.fehler,1):msg(j.text);BUSY=false}});
document.addEventListener('input',e=>{const el=e.target;if(el.dataset&&el.dataset.fest!==undefined){clearTimeout(el._t);el._t=setTimeout(async()=>{const c=ST.steuer[+el.dataset.fest];c.fest=+el.value;const j=await api('/api/luefter',{id:c.id,modus:'fest',fest:c.fest,quelle:c.quelle,kurve:c.kurve});j.fehler?msg(j.fehler,1):msg('Lüfter '+c.fest+' %')},400)}});
document.addEventListener('focusin',e=>{if(e.target.matches&&e.target.matches('#main input,#main select'))EDIT=true});
document.addEventListener('focusout',e=>{if(e.target.matches&&e.target.matches('#main input,#main select'))setTimeout(()=>{if(!document.activeElement||!document.activeElement.matches('#main input,#main select'))EDIT=false},300)});
loadPcs();suche();
</script></body></html>"""


WECKEN_HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>PC aufwecken</title><style>
*{box-sizing:border-box}body{margin:0;background:#EEF2FA;color:#14213D;font-family:Segoe UI,Roboto,sans-serif}
main{max-width:640px;margin:0 auto;padding:16px}h1{font-size:24px;margin:8px 0 14px}h2{font-size:17px;margin:0 0 10px}
.c{background:#fff;border-radius:20px;padding:16px;margin-bottom:12px;box-shadow:0 1px 8px rgba(20,33,61,.08)}
a.zur{color:#2F6BFF;font-weight:700;text-decoration:none}input{width:100%;min-height:46px;border:1px solid #DCE6F7;border-radius:12px;padding:0 12px;font-size:16px;margin-bottom:8px}
button{min-height:46px;border:0;border-radius:14px;padding:0 16px;font-size:15px;font-weight:700;background:#2F6BFF;color:#fff}
button.w{background:#E8EEFB;color:#14213D}.pc{display:flex;gap:10px;align-items:center;flex-wrap:wrap}.pc div{flex:1;min-width:150px}
.s{font-size:13px;color:#51607E}pre{background:#14213D;color:#fff;border-radius:12px;padding:12px;font-size:13px;white-space:pre-wrap;word-break:break-all}
#msg{font-weight:700;min-height:22px;margin-bottom:8px}li{margin-bottom:6px}.top{display:flex;justify-content:space-between;align-items:center;gap:8px;margin-bottom:8px}.top b{font-size:17px}.bd{font-weight:800;font-size:13px;border-radius:999px;padding:4px 12px}.bd.ok{background:#DDF5E7;color:#1E9E5C}.bd.no{background:#FDE4E7;color:#e5384a}.kv{display:grid;grid-template-columns:auto 1fr;gap:3px 14px;font-size:14px;margin-bottom:10px}.kv span{color:#51607E}.btns{display:flex;gap:8px}.btns button{flex:1}</style></head><body><main>
<a class="zur" href="/m">‹ Zurück</a><h1>PC aufwecken</h1><div id="msg" role="status"></div><div id="list"></div>
<div class="c"><h2>Im Netz gefunden</h2><div class="s" style="margin-bottom:8px">Der Server sucht selbst. Ausgeschaltete Geräte stehen oben, wahrscheinliche PCs sind markiert. Wähle deinen PC aus, dann speichert die App Name, MAC und IP selbst.</div><div id="found"></div><button class="w" id="rescan" style="margin-top:8px">Netz jetzt neu suchen</button></div>
<div class="c"><h2>PC hinzufügen</h2><input id="nm" placeholder="Name, z. B. Haupt-PC"><input id="mac" placeholder="MAC-Adresse, z. B. AA:BB:CC:DD:EE:FF">
<input id="ip" placeholder="IP-Adresse des PCs (zeigt EIN/AUS)"><button id="add">Speichern</button></div>
<div class="c"><h2>Kann mein PC geweckt werden?</h2><div class="s">Am PC, der geweckt werden soll, PowerShell als Administrator öffnen. Zum Prüfen:</div>
<pre>Get-NetAdapter -Physical | Format-List Name,InterfaceDescription,MacAddress
Get-NetAdapterPowerManagement
powercfg /a</pre><div class="s"><b>Enabled</b> = an, <b>Disabled</b> = vorhanden, aber aus, <b>Unsupported</b> = geht nicht.</div>
<div class="s" style="margin-top:10px">Einschalten (Name des Adapters, meist WLAN):</div><pre>Enable-NetAdapterPowerManagement -Name "WLAN" -WakeOnMagicPacket</pre>
<ul class="s"><li>PC in den Standby schicken, nicht herunterfahren. Netzteil angeschlossen lassen.</li><li>PC und Server müssen im selben Heimnetz sein.</li>
<li>Klappt es nicht: im Geräte-Manager beim Adapter unter „Erweitert“ und „Energieverwaltung“ das Aufwecken erlauben.</li></ul></div></main><script>
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
async function load(){try{const r=await fetch('/api/wol'),j=await r.json();if(!r.ok||!j.pcs)throw 0;
 $('#found').innerHTML=(j.gefunden||[]).map(g=>`<div class="pc" style="padding:8px 0;border-top:1px solid #EEF2FA"><div><b>${esc(g.name)}</b>${g.pc?' <span class="s">· wahrscheinlich PC</span>':''} · ${g.online?'<span style="color:#1E9E5C">EIN</span>':'<span style="color:#e5384a">AUS</span>'}<div class="s">${esc(g.mac)} ${esc(g.ip)}</div></div><button data-g="1" data-n="${esc(g.name)}" data-m="${esc(g.mac)}" data-i="${esc(g.ip)}">Als PC speichern</button></div>`).join('')||'<div class="s">Noch nichts gefunden. Tippe auf „Netz jetzt neu suchen“.</div>';
 $('#list').innerHTML=j.pcs.map((p,n)=>{const dup=j.pcs.filter(x=>x.name===p.name).length>1,ein=p.status==='EIN',pc=p.pc;
 const rows=[['MAC',p.mac],['IP',p.ip||'–'],p.status?['Erreichbar über',ein?(p.wie||'–')+(p.ms!=null?' · '+p.ms+' ms':''):'nicht erreichbar']:null,p.dauer?[p.dauer_status==='EIN'?'An seit':'Aus seit',p.dauer]:null,p.zuletzt?['Zuletzt erreichbar',p.zuletzt]:null,pc?['CPU',(pc.cpu!=null?pc.cpu+' %':'–')+(pc.temp!=null?' · '+pc.temp+' °C':'')]:null,pc&&pc.ram!=null?['Arbeitsspeicher',pc.ram+' %']:null,pc&&pc.gpu!=null?['Grafik',pc.gpu+' °C']:null].filter(Boolean);
 return `<div class="c"><div class="top"><div><b>${esc(p.name)}</b>${dup?' <span class="s">(Adapter '+(j.pcs.filter(x=>x.name===p.name).indexOf(p)+1)+')</span>':''}</div>${p.status?'<span class="bd '+(ein?'ok':'no')+'">'+(ein?'EIN':'AUS')+'</span>':''}</div><div class="kv">${rows.map(r=>'<span>'+esc(r[0])+'</span><b>'+esc(r[1])+'</b>').join('')}</div><div class="btns"><button data-a="wake" data-m="${esc(p.mac)}">Aufwecken</button><button class="w" data-a="del" data-m="${esc(p.mac)}">Löschen</button></div></div>`}).join('')||'<div class="c s">Noch kein PC eingetragen.</div>'}catch(e){$('#msg').textContent='Server nicht erreichbar oder noch nicht aktualisiert.'}}
async function act(b){try{const r=await fetch('/api/wol',{method:'POST',body:JSON.stringify(b)}),j=await r.json();if(!r.ok||j.fehler)throw j.fehler||'Fehlgeschlagen';
 $('#msg').textContent=b.aktion==='wake'?'Aufweckpaket gesendet. Das Aufwachen kann bis zu einer Minute dauern.':'Gespeichert';load();return true}catch(e){$('#msg').textContent=e}}
$('#found').onclick=e=>{const b=e.target.closest('[data-g]');if(b)act({aktion:'add',name:b.dataset.n,mac:b.dataset.m,ip:b.dataset.i})};
$('#rescan').onclick=async()=>{$('#msg').textContent='Suche läuft …';try{await fetch('/api/discover',{method:'POST',body:'{}'})}catch(e){}setTimeout(()=>{load();$('#msg').textContent=''},6000)};
$('#list').onclick=e=>{const b=e.target.closest('[data-a]');if(!b)return;if(b.dataset.a==='del'&&!confirm('PC wirklich löschen?'))return;act({aktion:b.dataset.a,mac:b.dataset.m})};
$('#add').onclick=async()=>{if(await act({aktion:'add',name:$('#nm').value,mac:$('#mac').value,ip:$('#ip').value}))['#nm','#mac','#ip'].forEach(s=>$(s).value='')};
load();setInterval(load,8000);
</script></body></html>"""


def login_page(setup=False, msg=""):
    titel = "Zugangscode festlegen" if setup else "IP Monitor"
    text = ("Willkommen! Lege jetzt den Zugangscode fest (mind. 8 Zeichen). Damit meldest du dich später in der App und auf dem Handy an."
            if setup else "Bitte den Zugangscode eingeben.")
    return ('<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">'
            '<title>IP Monitor</title><link rel="manifest" href="/manifest.json"><meta name="theme-color" content="#2f6bff">'
            '<style>' + PAGE_CSS + '</style></head><body><form class="b" id="f"><h1>' + titel + '</h1><p>' + text + '</p>'
            '<input id="c" type="password" autocomplete="current-password" placeholder="Zugangscode" aria-label="Zugangscode" autofocus>'
            '<div class="e" id="e">' + msg + '</div><button>' + ("Festlegen" if setup else "Anmelden") + '</button></form><script>'
            'document.getElementById("f").onsubmit=async function(ev){ev.preventDefault();var c=document.getElementById("c").value;'
            + ('var r=await fetch("/api/setup",{method:"POST",body:JSON.stringify({code:c})});var j=await r.json();'
               'if(j.fehler){document.getElementById("e").textContent=j.fehler;return}' if setup else '') +
            'document.cookie="ipm_t="+encodeURIComponent(c)+"; Path=/; Max-Age=31536000; SameSite=Strict";location.href=location.pathname}'
            '</script></body></html>')


WOHN_VORLAGEN = {   # D = echter Plan des Nutzers (ca.-Masse); A-C grobe Vorlagen. Danach frei aenderbar
    "D  DEINE Wohnung (Original-Grundriss, 4 Räume)": {
        "rooms": [{"n": "Schlafzimmer 14,0 m²", "x": 0, "y": 1.80, "w": 3.4, "h": 4.15},
                  {"n": "Wohnzimmer 19,1 m²", "x": 3.7, "y": 1.80, "w": 5.9, "h": 2.7},
                  {"n": "Wohnzimmer (Nische)", "x": 7.15, "y": 4.50, "w": 2.45, "h": 1.2},
                  {"n": "Küche 5,4 m²", "x": 3.7, "y": 4.60, "w": 2.2, "h": 2.45},
                  {"n": "Bad 3,7 m²", "x": 3.7, "y": 7.05, "w": 2.2, "h": 1.65},
                  {"n": "Flur 6,4 m²", "x": 5.9, "y": 5.70, "w": 1.8, "h": 3.5},
                  {"n": "Schlafzimmer 11,5 m²", "x": 3.7, "y": 9.20, "w": 3.2, "h": 3.6},
                  {"n": "Kinderzimmer 9,6 m²", "x": 7.0, "y": 9.20, "w": 2.5, "h": 3.84},
                  {"n": "Balkon", "x": 5.7, "y": 0.00, "w": 3.9, "h": 1.8},
                  {"n": "Balkon", "x": 3.7, "y": 0.70, "w": 2.0, "h": 1.1}],
        "doors": [{"x": 3.55, "y": 4.00, "o": "v"},
                  {"x": 5.9, "y": 5.10, "o": "v"},
                  {"x": 5.9, "y": 7.80, "o": "v"},
                  {"x": 6.3, "y": 5.70, "o": "h"},
                  {"x": 6.1, "y": 9.20, "o": "h"},
                  {"x": 7.0, "y": 9.20, "o": "h"},
                  {"x": 7.7, "y": 7.00, "o": "v"},
                  {"x": 8.0, "y": 1.80, "o": "h"}]},
    "A  Lobeda-West ca. 73 m² (Flur in der Mitte)": {
        "rooms": [{"n": "Wohnzimmer", "x": 0, "y": 0, "w": 4.8, "h": 3.9}, {"n": "Schlafzimmer", "x": 4.8, "y": 0, "w": 3.6, "h": 3.9},
                  {"n": "Flur", "x": 0, "y": 3.9, "w": 8.4, "h": 1.2}, {"n": "Kinderzimmer", "x": 0, "y": 5.1, "w": 3.0, "h": 3.6},
                  {"n": "Arbeitszimmer", "x": 3.0, "y": 5.1, "w": 2.7, "h": 3.6}, {"n": "Küche", "x": 5.7, "y": 5.1, "w": 2.7, "h": 2.3},
                  {"n": "Bad", "x": 5.7, "y": 7.4, "w": 2.7, "h": 1.3}],
        "doors": [{"x": 3.6, "y": 3.9, "o": "h"}, {"x": 5.6, "y": 3.9, "o": "h"}, {"x": 1.0, "y": 5.1, "o": "h"}, {"x": 3.6, "y": 5.1, "o": "h"},
                  {"x": 6.2, "y": 5.1, "o": "h"}, {"x": 5.7, "y": 7.6, "o": "v"}]},
    "B  Lobeda-Ost ca. 78 m² (Wohnküche, Zimmer nebeneinander)": {
        "rooms": [{"n": "Wohnzimmer", "x": 0, "y": 0, "w": 4.4, "h": 4.2}, {"n": "Küche", "x": 4.4, "y": 0, "w": 3.0, "h": 2.8},
                  {"n": "Bad", "x": 4.4, "y": 2.8, "w": 3.0, "h": 1.4}, {"n": "Flur", "x": 0, "y": 4.2, "w": 7.4, "h": 1.2},
                  {"n": "Schlafzimmer", "x": 0, "y": 5.4, "w": 3.8, "h": 3.4}, {"n": "Kinderzimmer", "x": 3.8, "y": 5.4, "w": 3.6, "h": 3.4}],
        "doors": [{"x": 1.0, "y": 4.2, "o": "h"}, {"x": 5.0, "y": 4.2, "o": "h"}, {"x": 4.4, "y": 1.0, "o": "v"}, {"x": 1.2, "y": 5.4, "o": "h"}, {"x": 4.6, "y": 5.4, "o": "h"}]},
    "C  Plattenbau ca. 70 m² (Durchgangszimmer, schmal)": {
        "rooms": [{"n": "Wohnzimmer", "x": 0, "y": 0, "w": 3.6, "h": 5.0}, {"n": "Esszimmer", "x": 3.6, "y": 0, "w": 3.0, "h": 5.0},
                  {"n": "Schlafzimmer", "x": 0, "y": 5.0, "w": 3.6, "h": 3.6}, {"n": "Kinderzimmer", "x": 3.6, "y": 5.0, "w": 3.0, "h": 3.6},
                  {"n": "Küche", "x": 6.6, "y": 0, "w": 2.4, "h": 3.0}, {"n": "Flur / Bad", "x": 6.6, "y": 3.0, "w": 2.4, "h": 5.6}],
        "doors": [{"x": 3.6, "y": 2.0, "o": "v"}, {"x": 6.6, "y": 1.0, "o": "v"}, {"x": 6.6, "y": 5.8, "o": "v"}, {"x": 3.6, "y": 6.2, "o": "v"}, {"x": 6.6, "y": 3.4, "o": "v"}]},
}


WOHNUNG_HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Wohnung – IP Monitor</title><link rel="icon" href="/icon.png">
<style>*{box-sizing:border-box}body{margin:0;font:14px system-ui,Segoe UI,sans-serif;background:#F3F7FD;color:#0F1F3D}header{background:#2F6BFF;color:#fff;padding:12px 16px;display:flex;gap:12px;align-items:center}header a{color:#fff;text-decoration:none;background:#4D80FF;border-radius:18px;padding:7px 14px;font-weight:700}h1{font-size:18px;margin:0}
main{display:flex;gap:12px;padding:12px;flex-wrap:wrap}.p{background:#fff;border:1px solid #DCE6F7;border-radius:16px;padding:12px;width:290px;max-width:100%}.p h3{margin:10px 0 4px;font-size:13px}
.seg{display:flex;gap:4px}.seg button,.b{flex:1;border:0;border-radius:10px;padding:8px;background:#E8F0FF;color:#1E4FD8;font-weight:700;cursor:pointer}.seg button.on{background:#2F6BFF;color:#fff}.b.r{background:#FDE6E9;color:#B3202F;width:100%;margin-top:6px}.b.w{width:100%;margin-top:6px}
select{width:100%;padding:8px;border-radius:10px;border:1px solid #DCE6F7;margin-bottom:8px}label{display:flex;gap:8px;align-items:center;padding:3px 0;font-size:13px}#fl{max-height:230px;overflow:auto}.h{color:#5B6B86;font-size:12px;margin:6px 0}
#w{flex:1;min-width:300px}canvas{background:#fff;border:1px solid #DCE6F7;border-radius:16px;width:100%;touch-action:none}</style></head><body>
<header><a href="/m">‹ Geräte</a><h1>Wohnung</h1><span style="font-size:12px;opacity:.9">Bluetooth-Radar am PC · WLAN-Radar am Router</span></header><main><div class="p"><div style="display:flex;gap:6px"><button class="b" id="sv" style="background:#2F6BFF;color:#fff">💾 Speichern</button></div><div class="h" id="st"></div><select id="v"></select><div class="seg" id="md"><button class="on" data-m="m">Markieren</button><button data-m="z">Zimmer</button><button data-m="t">Türen</button></div><div class="h" id="hl"></div><div id="mi" class="h" style="color:#0F1F3D"></div>
<div style="display:flex;gap:6px;align-items:center;margin:4px 0"><button class="b" id="zi" style="flex:0 0 44px">＋</button><button class="b" id="zo" style="flex:0 0 44px">－</button><button class="b" id="zf">⤢ Einpassen</button><span class="h" id="zl">100 %</span></div><button class="b w" id="rn" style="background:#2F6BFF;color:#fff;margin:0 0 6px">◎ Radar jetzt drehen</button><label><input type="checkbox" id="rad" checked> Radar-Effekt</label><h3>Feste Punkte</h3><div id="fx"></div><h3>WLAN / Bluetooth in Reichweite</h3><div id="fl"></div><button class="b r" id="cm">Alle Markierungen entfernen</button></div><div id="w"><canvas id="c" width="900" height="760"></canvas></div><div class="p"><h3 style="margin-top:0;font-size:15px">Beobachtet</h3><div class="h">immer sichtbar – Antippen zeigt das Gerät auf dem Plan</div><div id="wl"></div></div></main>
<script>
const V=__VORLAGEN__;let P={rooms:[],doors:[],marks:[]},mode='m',drag=null,F=[];const $=s=>document.querySelector(s),cv=$('#c'),x=cv.getContext('2d');
const FIX=[['pc','PC mit Bluetooth-Modul','#1E9E5A'],['r1','Router Fritzbox','#F59E0B'],['r2','Router Internet-Hub','#E07B00']];
const H={m:'Häkchen setzen, der Punkt erscheint in der Mitte, dann mit dem Finger/der Maus an die Stelle ziehen. Lang drücken / Rechtsklick entfernt ihn.',z:'Auf leerer Fläche ziehen = neues Zimmer. Zimmer ziehen = verschieben. Doppeltipp = Name/Maß. Rechtsklick = löschen.',t:'Auf eine Wand tippen = Tür. Auf eine Tür tippen = drehen. Rechtsklick = löschen.'};
let ZM=1,PX=0,PY=0,SW0={ble:Date.now(),wlan:Date.now()},SCT={ble:null,wlan:null},DUR=4500,DEV=[],dirty=false,savedAt='',found={},seen=null;
function st(){$('#st').innerHTML=dirty?'<span style="color:#B45309">● noch nicht gespeichert</span>':'<span style="color:#15803D">✓ Gespeichert'+(savedAt?' um '+savedAt:'')+'</span>'}
function save(){dirty=true;st();fetch('/api/wohnung',{method:'POST',body:JSON.stringify(P)}).then(r=>{if(r.ok){dirty=false;savedAt=new Date().toTimeString().slice(0,5);st()}}).catch(()=>{})}
function inside(a,b){return P.rooms.some(r=>a>=r.x&&a<=r.x+r.w&&b>=r.y&&b<=r.y+r.h)}
function bestAng(pc,d,pref){const ok=[];for(let i=0;i<72;i++){const a=i*5*Math.PI/180;ok.push(inside(pc.x+d*Math.cos(a),pc.y+d*Math.sin(a)))}if(pref!=null&&ok[Math.floor((pref%360)/5)])return pref;let bl=0,bs=0,run=0,st0=0;for(let k=0;k<144;k++){if(ok[k%72]){if(!run)st0=k;run++;if(run>bl&&run<=72){bl=run;bs=st0}}else run=0}return bl?((bs+bl/2)*5)%360:(pref||0)}
const bound=m=>!!m.router,free=m=>!m.pin&&(m.kind==='ble'||(m.kind==='wlan'&&!bound(m)));
const ftyp=m=>m.kind==='ble'?'ble':'wlan',cenOf=t=>{const m=P.marks.find(q=>q.kind===(t==='ble'?'pc':'r1'));if(m)return{x:m.x,y:m.y,prov:false};const c=cen();return{x:c[0]+(t==='ble'?-1:1),y:c[1],prov:true}},cm=m=>cenOf(ftyp(m)),lastr=f=>(f.rssi!=null&&f.in_range!==false)?f.rssi:(f.lrssi!=null?f.lrssi:f.best),refn=m=>m.kind==='ble'?'PC':(bound(m)?'PC aus':'Router'),gt=f=>'außer Reichweite · zuletzt '+(f.last?new Date(f.last*1000).toTimeString().slice(0,5):'?')+(lastr(f)!=null?' · '+lastr(f)+' dBm · ca. '+dist(f).toFixed(1)+' m':'');
function mpos(m,f){if(!free(m))return[m.x,m.y];const pc=cm(m);if(f){const d0=dist(f);if(d0)m.d=+d0.toFixed(2)}let d=m.d||2;const rm=rmax(pc),far=d>rm;if(far)d=rm;if(m.ang==null){m.ang=(m.x!=null)?(Math.atan2(m.y-pc.y,m.x-pc.x)*180/Math.PI+360)%360:(far?Math.random()*360:bestAng(pc,d))}else if(!far&&!inside(pc.x+d*Math.cos(m.ang*Math.PI/180),pc.y+d*Math.sin(m.ang*Math.PI/180)))m.ang=bestAng(pc,d,m.ang);if(m.da==null)m.da=m.ang;const r=m.da*Math.PI/180;return[pc.x+d*Math.cos(r),pc.y+d*Math.sin(r)]}
function rmax(pc){let f=3;for(const r of P.rooms)for(const dx of[0,r.w])for(const dy of[0,r.h])f=Math.max(f,Math.hypot(r.x+dx-pc.x,r.y+dy-pc.y));return f+.6}
function anim(){for(const m of P.marks)if(free(m)&&m.ang!=null){let df=((m.ang-(m.da??m.ang)+540)%360)-180;if(Math.abs(df)>.6)m.da=((m.da??m.ang)+df*.22+360)%360;else m.da=m.ang}}
function retarget(t){for(const m of P.marks){const f=F.find(y=>y.key===m.key);if(!free(m)||!f||!f.in_range||m.ang==null||(t&&ftyp(m)!==t))continue;const pc=cm(m),d=dist(f);if(d>rmax(pc)){m.ang=(m.ang+Math.random()*70-35+360)%360;continue}let ok=false;for(let i=0;i<14&&!ok;i++){const a=(m.ang+(Math.random()*70-35)+360)%360;if(inside(pc.x+d*Math.cos(a*Math.PI/180),pc.y+d*Math.sin(a*Math.PI/180))){m.ang=a;ok=true}}if(!ok)m.ang=bestAng(pc,d,m.ang)}}
const COMP=['Osten','Südosten','Süden','Südwesten','Westen','Nordwesten','Norden','Nordosten'];const comp=d=>COMP[Math.floor(((d%360)+22.5)/45)%8];
function geo(){let mw=Math.max(8.5,...P.rooms.map(r=>r.x+r.w))+1,mh=Math.max(7.5,...P.rooms.map(r=>r.y+r.h))+1,s=Math.min((cv.width-40)/mw,(cv.height-40)/mh);return s}
const px=(a,s)=>20+a*s,mt=(p,s)=>(p-20)/s,sn=(v,t=.1)=>Math.round(v/t)*t;
let MEAS=null,MH=null,CAL={ble:1,wlan:1},NCAL={ble:0,wlan:0},CFG={},LASTSCAN={ble:Date.now(),wlan:Date.now()};const qp=r=>r==null?0:Math.max(0,Math.min(100,Math.floor((r+100)*100/60))),qw=p=>p>=80?['sehr gut','#15803D']:p>=60?['gut','#15803D']:p>=40?['mäßig','#B45309']:['schwach','#D93A4B'];
function dist(f,raw){const rs=(f.rssi!=null&&f.in_range!==false)?f.rssi:(f.lrssi!=null?f.lrssi:f.best);if(rs==null)return 0;const r=f.typ==='wlan'?-40:-59;return Math.max(.3,Math.min(99,Math.pow(10,(r-rs)/27)*(raw?1:(CAL[f.typ==='wlan'?'wlan':'ble']||1))))}
function calib(){const R={ble:[],wlan:[]};for(const m of P.marks){const f=F.find(y=>y.key===m.key);if(m.pin&&R[m.kind]&&m.x!=null&&f&&f.in_range&&f.rssi!=null){const c=cenOf(m.kind);if(c.prov)continue;const t=Math.hypot(m.x-c.x,m.y-c.y);if(t>.3)R[m.kind].push(t/dist(f,true))}}for(const k of['ble','wlan']){const r=R[k].sort((a,b)=>a-b);NCAL[k]=r.length;CAL[k]=r.length?Math.max(.4,Math.min(2.5,r[r.length>>1])):1}}
function pin(key){let m=P.marks.find(q=>q.key===key);const f=F.find(y=>y.key===key);if(!m){if(!f)return;tick(key,f.typ==='wlan'?'wlan':'ble',f.anzeige||key,true);m=P.marks.find(q=>q.key===key);if(!m)return}if(m.pin){delete m.pin;if(m.kind==='ble'||m.kind==='wlan'){delete m.x;delete m.y;delete m.ang;delete m.da}}else{let[x,y]=mpos(m,f);if(x==null){const r1=P.marks.find(q=>q.kind==='r1');[x,y]=r1?[r1.x+1.2,r1.y+1]:cen()}m.x=+x.toFixed(2);m.y=+y.toFixed(2);m.pin=true}calib();save();draw();lists();wlist.sg=null;wlist()}
let RAD=true;
function sweep_(s){if(!RAD)return;const now=Date.now(),fb={};F.forEach(f=>fb[f.key]=f);const CL={ble:['47,107,255','#2F6BFF','#C9DAFF','#8AA6E6','#9DBBFF','122,92,255'],wlan:['245,158,11','#F59E0B','#F8DDB0','#C98A1A','#F2C477','245,158,11']};
 for(const t of['ble','wlan']){const o=cenOf(t),c=CL[t],a=px(o.x,s),b=px(o.y,s);let far=3;for(const r of P.rooms)for(const dx of[0,r.w])for(const dy of[0,r.h])far=Math.max(far,Math.hypot(r.x+dx-o.x,r.y+dy-o.y));const R=(far+.6)*s,step=far<7?1:2,el=now-SW0[t],beam=el<DUR,ang=Math.min(el/DUR,1)*Math.PI*2;
  if(beam)for(let i=40;i>=1;i--){const q=1-i/40;x.fillStyle='rgba('+c[0]+','+(.42*Math.pow(q,1.7)).toFixed(3)+')';x.beginPath();x.moveTo(a,b);x.arc(a,b,R,ang-i*.032-.032,ang-i*.032+.004);x.closePath();x.fill()}
  x.textAlign='left';for(let i=1;i*step<=far+1;i++){x.strokeStyle=c[2];x.lineWidth=1;x.beginPath();x.arc(a,b,i*step*s,0,7);x.stroke();x.fillStyle=c[3];x.font='9px system-ui';x.fillText(i*step+' m',a+4,t==='ble'?b-i*step*s+10:b+i*step*s-4)}x.textAlign='center';
  x.strokeStyle=c[4];x.lineWidth=2;x.beginPath();x.arc(a,b,R,0,7);x.stroke();if(beam){x.strokeStyle=c[1];x.beginPath();x.moveTo(a,b);x.lineTo(a+Math.cos(ang)*R,b+Math.sin(ang)*R);x.stroke()}
  for(const m of P.marks){const f=fb[m.key];if(!free(m)||ftyp(m)!==t||!f||!f.in_range)continue;const[mx,my]=mpos(m,f),X=px(mx,s),Y=px(my,s);const th=(Math.atan2(Y-b,X-a)+7*Math.PI)%(Math.PI*2);const ts=(el-th/(Math.PI*2)*DUR)/1000,lit=ts<0?0:Math.pow(Math.max(0,1-ts/4),1.6),rad=9+16*Math.min(Math.max(ts,0)/1.5,1);x.strokeStyle='rgba('+c[5]+','+(lit*.9).toFixed(2)+')';x.lineWidth=2;x.beginPath();x.arc(X,Y,rad,0,7);x.stroke();x.fillStyle='rgba('+c[5]+','+(.25+.75*lit).toFixed(2)+')';x.beginPath();x.arc(X,Y,5,0,7);x.fill()}
  for(const k in found){const age=(now-found[k])/2200;if(age>1){delete found[k];continue}const m=P.marks.find(q=>q.key===k);if(!m||!free(m)||ftyp(m)!==t)continue;const[mx,my]=mpos(m,fb[k]),X=px(mx,s),Y=px(my,s);x.strokeStyle='rgba('+c[5]+','+(1-age).toFixed(2)+')';x.lineWidth=3;x.beginPath();x.arc(X,Y,8+46*age,0,7);x.stroke();x.setLineDash([2,4]);x.beginPath();x.moveTo(a,b);x.lineTo(X,Y);x.stroke();x.setLineDash([])}
  x.fillStyle=c[1];x.beginPath();x.arc(a,b,3,0,7);x.fill()}}
function draw(){const s=geo();x.setTransform(1,0,0,1,0,0);x.clearRect(0,0,cv.width,cv.height);x.setTransform(ZM,0,0,ZM,PX,PY);const X0=-PX/ZM,X1=(cv.width-PX)/ZM,Y0=-PY/ZM,Y1=(cv.height-PY)/ZM;x.strokeStyle='#EEF3FB';x.lineWidth=1;for(let i=Math.floor((X0-20)/s);px(i,s)<X1;i++){x.beginPath();x.moveTo(px(i,s),Y0);x.lineTo(px(i,s),Y1);x.stroke()}for(let i=Math.floor((Y0-20)/s);px(i,s)<Y1;i++){x.beginPath();x.moveTo(X0,px(i,s));x.lineTo(X1,px(i,s));x.stroke()}
 x.textAlign='center';for(const r of P.rooms){x.fillStyle=/Balkon/.test(r.n)?'#EEF6EE':'#F6F9FF';x.strokeStyle='#1E4FD8';x.lineWidth=3;x.fillRect(px(r.x,s),px(r.y,s),r.w*s,r.h*s);x.strokeRect(px(r.x,s),px(r.y,s),r.w*s,r.h*s);x.fillStyle='#0F1F3D';x.font='bold 13px system-ui';x.fillText(r.n,px(r.x+r.w/2,s),px(r.y,s)+18);x.fillStyle='#5B6B86';x.font='10px system-ui';x.fillText(r.w.toFixed(1)+' × '+r.h.toFixed(1)+' m · ca. '+(r.w*r.h).toFixed(0)+' m²',px(r.x+r.w/2,s),px(r.y,s)+33)}
 for(const d of P.doors){const a=px(d.x,s),b=px(d.y,s),L=.9*s;x.strokeStyle='#fff';x.lineWidth=7;x.beginPath();if(d.o==='h'){x.moveTo(a,b);x.lineTo(a+L,b)}else{x.moveTo(a,b);x.lineTo(a,b+L)}x.stroke();x.strokeStyle='#F59E0B';x.lineWidth=2;x.beginPath();if(d.o==='h'){x.arc(a,b,L,0,Math.PI/2);x.moveTo(a,b);x.lineTo(a,b+L)}else{x.arc(a,b,L,1.5*Math.PI,2*Math.PI);x.moveTo(a,b);x.lineTo(a+L,b)}x.stroke()}
 const fb={};F.forEach(f=>fb[f.key]=f);
 for(const m of P.marks){const f=fb[m.key];if(!free(m)||!f)continue;const d=dist(f),c0=cm(m);if(!d||d>rmax(c0))continue;const rr=d*s,A=px(c0.x,s),B=px(c0.y,s),col=m.kind==='ble'?'122,92,255':'245,158,11';if(!f.in_range){x.setLineDash([2,7]);x.strokeStyle='rgba('+col+',.22)';x.lineWidth=1;x.beginPath();x.arc(A,B,rr,0,7);x.stroke();x.setLineDash([]);continue}x.setLineDash([3,5]);x.strokeStyle='rgba('+col+',.33)';x.lineWidth=1;x.beginPath();x.arc(A,B,rr,0,7);x.stroke();x.setLineDash([]);x.strokeStyle='rgba('+col+',.6)';x.lineWidth=3;for(let i=0;i<72;i++){const an=i*5*Math.PI/180;if(inside(c0.x+d*Math.cos(an),c0.y+d*Math.sin(an))){x.beginPath();x.arc(A,B,rr,an,an+.095);x.stroke()}}}
 sweep_(s);
 for(const m of P.marks){if(m.kind==='wlan'&&!m.pin&&bound(m))continue;const f=fb[m.key],[mx,my]=mpos(m,f),a=px(mx,s),b=px(my,s),col={pc:'#1E9E5A',r1:'#F59E0B',r2:'#E07B00',ble:'#7A5CFF',wlan:'#EA8A0A',ip:'#2F6BFF'}[m.kind]||'#2F6BFF';x.globalAlpha=((m.kind==='ble'||m.kind==='wlan')&&!(f&&f.in_range))?.4:1;
  x.fillStyle=col;x.strokeStyle='#fff';x.lineWidth=2;if(['pc','r1','r2','ip'].includes(m.kind)){x.fillRect(a-12,b-12,24,24);x.strokeRect(a-12,b-12,24,24)}else{x.beginPath();x.arc(a,b,10,0,7);x.fill();x.stroke()}
  if(m.pin&&(m.kind==='ble'||m.kind==='wlan')){const pc=cm(m);x.strokeStyle='#7A5CFF88';x.setLineDash([6,4]);x.lineWidth=1.5;x.beginPath();x.moveTo(px(pc.x,s),px(pc.y,s));x.lineTo(a,b);x.stroke();x.setLineDash([]);x.fillStyle='#0F1F3D';x.textAlign='left';x.font='13px system-ui';x.fillText('📌',a+12,b-12);x.textAlign='center'}if(f&&f.neu&&Math.floor(Date.now()/500)%2===0){x.strokeStyle='#B45309';x.lineWidth=5;x.beginPath();x.arc(a,b,21,0,7);x.stroke()}if(f&&f.neu){x.strokeStyle='#B45309';x.lineWidth=3;x.beginPath();x.arc(a,b,16,0,7);x.stroke();x.fillStyle='#B45309';x.textAlign='left';x.font='bold 10px system-ui';x.fillText('NEU',a+18,b-14);x.textAlign='center'}x.fillStyle='#fff';x.font='bold 9px system-ui';x.fillText({pc:'PC',r1:'R1',r2:'R2',ble:'B',wlan:'W',ip:'IP'}[m.kind]||'?',a,b+3);x.fillStyle='#0F1F3D';x.font='bold 11px system-ui';x.fillText((m.label||'').slice(0,26),a,b+26);if(f&&!f.in_range&&f.last){x.fillStyle='#5B6B86';x.font='10px system-ui';x.fillText('zuletzt '+new Date(f.last*1000).toTimeString().slice(0,5)+(lastr(f)!=null?' · '+lastr(f)+' dBm · ca. '+dist(f).toFixed(1)+' m':''),a,b+39)}x.globalAlpha=1}
 const nets=P.marks.filter(m=>m.kind==='wlan'&&!m.pin&&bound(m));if(nets.length){const r1=cenOf('wlan'),A=px(r1.x,s),B=px(r1.y,s),bw=190,bh=48,right=A+20+bw<cv.width-6,x0=right?A+20:A-20-bw,y0=Math.max(4,B-nets.length*(bh+3)/2);
  nets.forEach((m,i)=>{const f=fb[m.key],on=f&&f.in_range,yy=y0+i*(bh+3),col=(f&&f.neu)?'#B45309':on?'#2F6BFF':'#8A97AD';x.fillStyle='#fff';x.strokeStyle=col;x.lineWidth=2;x.fillRect(x0,yy,bw,bh);x.strokeRect(x0,yy,bw,bh);x.strokeStyle=col+'66';x.lineWidth=1;x.beginPath();x.moveTo(A+(right?12:-12),B);x.lineTo(x0+(right?0:bw),yy+bh/2);x.stroke();const k=+(f&&f.kanal||0);x.textAlign='left';x.fillStyle=on?'#0F1F3D':'#8A97AD';x.font='bold 11px system-ui';x.fillText((on?'📶 ':'')+((f&&f.anzeige)||m.label).slice(0,16)+(k?(k<=14?' · 2,4 GHz':' · 5 GHz'):''),x0+6,yy+14);x.fillStyle=on?'#15803D':'#8A97AD';x.font='10px system-ui';if(on){const p=qp(f.rssi),[w,c]=qw(p);x.fillStyle='#E1EAFB';x.fillRect(x0+6,yy+34,70,6);x.fillStyle=c;x.fillRect(x0+6,yy+34,70*p/100,6);x.fillStyle=c;x.font='bold 10px system-ui';x.fillText('Signal '+p+' % · '+w,x0+82,yy+40)}x.fillStyle=on?'#15803D':'#8A97AD';x.font='10px system-ui';x.fillText(on?f.rssi+' dBm · ca. '+dist(f).toFixed(1)+' m vom PC':(f&&f.last?'zuletzt '+new Date(f.last*1000).toTimeString().slice(0,5)+(lastr(f)!=null?' · '+lastr(f)+' dBm · ca. '+dist(f).toFixed(1)+' m':''):'außer Reichweite'),x0+6,yy+27);if(f&&f.neu&&Math.floor(Date.now()/500)%2===0){x.strokeStyle='#B45309';x.lineWidth=4;x.strokeRect(x0-3,yy-3,bw+6,bh+6)};x.textAlign='center'})}

 for(const t of['ble','wlan']){const c=cenOf(t);if(c.prov){const a=px(c.x,s),b=px(c.y,s),k=t==='ble'?'#7A5CFF':'#F59E0B';x.save();x.setLineDash([3,3]);x.strokeStyle=k;x.lineWidth=2;x.fillStyle='#fff';x.fillRect(a-12,b-12,24,24);x.strokeRect(a-12,b-12,24,24);x.restore();x.fillStyle=k;x.font='bold 9px system-ui';x.fillText(t==='ble'?'PC?':'R1?',a,b+3)}}
 measDraw();x.setTransform(1,0,0,1,0,0);x.textAlign='left';x.fillStyle='#1E4FD8';x.font='bold 12px system-ui';x.fillText('◎ '+radarStatus('ble'),10,cv.height-10);x.fillStyle='#C98A1A';x.fillText('◎ '+radarStatus('wlan'),10,cv.height-27);x.textAlign='center';x.fillStyle='#B45309';let hy=16;for(const t of['ble','wlan'])if(cenOf(t).prov){x.fillText(t==='ble'?'Bluetooth-Radar: „PC mit Bluetooth-Modul“ ankreuzen und an die richtige Stelle ziehen (bis dahin: Mitte)':'WLAN-Radar: „Router Fritzbox“ ankreuzen und an die richtige Stelle ziehen (bis dahin: Mitte)',cv.width/2,hy);hy+=17}}
function measDraw(){if(!MEAS||!MH)return;const f=F.find(y=>y.key===MEAS);if(!f||f.rssi==null)return;const pc=cenOf(f.typ==='wlan'?'wlan':'ble');const s=geo(),est=dist(f,true),A=px(pc.x,s),B=px(pc.y,s),tru=Math.hypot(MH[0]-A,MH[1]-B)/s,fc=tru>.3?tru/est:1;x.strokeStyle='#7A5CFF';x.setLineDash([6,4]);x.lineWidth=2;x.beginPath();x.arc(A,B,est*s,0,7);x.stroke();x.setLineDash([]);x.strokeStyle='#2F6BFF';x.beginPath();x.moveTo(A,B);x.lineTo(MH[0],MH[1]);x.stroke();const bx=MH[0]+14,by=MH[1]+14;x.fillStyle='#fff';x.strokeStyle='#2F6BFF';x.lineWidth=1.5;x.fillRect(bx-4,by-3,200,50);x.strokeRect(bx-4,by-3,200,50);x.fillStyle='#0F1F3D';x.font='bold 11px system-ui';x.textAlign='left';x.fillText('Abstand zum '+(f.typ==='wlan'?'Router':'PC')+': '+tru.toFixed(1)+' m',bx,by+10);x.fillText('Signal sagt: '+est.toFixed(1)+' m (lila Ring)',bx,by+25);x.fillText('→ Faktor '+fc.toFixed(2),bx,by+40);x.textAlign='center'}
function measStart(key){const f=F.find(y=>y.key===key);if(f&&cenOf(f.typ==='wlan'?'wlan':'ble').prov){alert('Einmessen braucht den '+(f.typ==='wlan'?'Router-Punkt – „Router Fritzbox“':'PC-Punkt – „PC mit Bluetooth-Modul“')+' ankreuzen.');return}if(!f||!f.in_range||f.rssi==null){alert('Das Gerät ist gerade nicht in Reichweite – zum Einmessen braucht es ein aktuelles Signal.');return}if(!P.marks.some(q=>q.key===key))tick(key,f.typ==='wlan'?'wlan':'ble',f.anzeige||key,true);MEAS=key;MH=null;cv.style.cursor='crosshair';$('#mi').innerHTML='<b>📏 Einmessen: '+(f.anzeige||'').replace(/</g,'&lt;')+'</b><br>Fahre über die Karte und klicke dorthin, wo das Gerät wirklich steht.<div style="margin-top:6px"><button class="b" id="mok" style="display:none;background:#2F6BFF;color:#fff">✓ Hier einmessen</button> <button class="b r" id="mx" style="margin:0">Abbrechen</button></div>';$('#mx').onclick=measEnd;$('#mok').onclick=()=>measPlace(MH)}
function measEnd(){MEAS=null;MH=null;cv.style.cursor='';draw()}
function measPlace(p){const m=P.marks.find(q=>q.key===MEAS);if(!m||!p){measEnd();return}const s=geo();m.x=+mt(p[0],s).toFixed(2);m.y=+mt(p[1],s).toFixed(2);m.pin=true;const typ=m.kind==='wlan'?'wlan':'ble';measEnd();calib();save();lists();wlist.sg=null;wlist();minfo(m);$('#mi').innerHTML+='<br><b>Eingemessen – Abgleichfaktor '+CAL[typ].toFixed(2)+' für alle '+(typ==='ble'?'Bluetooth':'WLAN')+'-Geräte.</b>'}
function radarStatus(t){const nm=t==='ble'?'Bluetooth-Radar (PC)':'WLAN-Radar (Router)',el=Date.now()-SW0[t];if(CFG[t]===false)return nm+': Suche aus (Einstellung)';if(el<DUR)return nm+': Suchlauf – dreht';if(CFG.auto===false)return nm+': ruht · automatische Suche aus';const nx=Math.max(0,Math.round((CFG.intervall||30)-(Date.now()-LASTSCAN[t])/1000));return nm+': ruht · nächster Suchlauf in ca. '+nx+' s'}
setInterval(()=>{if(!drag){anim();draw()}},45);
function pos(e){const r=cv.getBoundingClientRect();return[((e.clientX-r.left)*cv.width/r.width-PX)/ZM,((e.clientY-r.top)*cv.height/r.height-PY)/ZM]}
function rawpos(e){const r=cv.getBoundingClientRect();return[(e.clientX-r.left)*cv.width/r.width,(e.clientY-r.top)*cv.height/r.height]}
function zoomAt(cx,cy,f){const nz=Math.max(.4,Math.min(8,ZM*f));PX=cx-(cx-PX)*nz/ZM;PY=cy-(cy-PY)*nz/ZM;ZM=nz;$('#zl').textContent=Math.round(ZM*100)+' %';draw()}
function fitView(){ZM=1;PX=PY=0;$('#zl').textContent='100 %';draw()}
const PTR=new Map();let pinch=null,pan0=null;
cv.addEventListener('wheel',e=>{e.preventDefault();const p=rawpos(e);zoomAt(p[0],p[1],e.deltaY<0?1.2:1/1.2)},{passive:false});
const hitM=(p)=>[...P.marks].reverse().find(m=>{if(m.kind==='wlan'&&!m.pin&&bound(m))return false;const s=geo(),[a,b]=mpos(m,F.find(f=>f.key===m.key));return Math.abs(px(a,s)-p[0])<16&&Math.abs(px(b,s)-p[1])<16}),
hitR=(p)=>{const s=geo(),a=mt(p[0],s),b=mt(p[1],s);return[...P.rooms].reverse().find(r=>a>=r.x&&a<=r.x+r.w&&b>=r.y&&b<=r.y+r.h)},
hitD=(p)=>{const s=geo();return P.doors.find(d=>Math.abs(px(d.x,s)-p[0])<26&&Math.abs(px(d.y,s)-p[1])<26)};
function edit(r){const v=prompt('Name, Breite, Höhe in Metern (z. B. Küche, 3.2, 2.8):',r.n+', '+r.w.toFixed(1)+', '+r.h.toFixed(1));if(!v)return;const q=v.split(/[,;]/).map(a=>a.trim());if(q[0])r.n=q[0].slice(0,30);if(q.length>=3){const w=parseFloat(q[1].replace(',','.')),h=parseFloat(q[2].replace(',','.'));if(w>0&&h>0){r.w=w;r.h=h}}}
cv.addEventListener('pointerdown',e=>{const p=pos(e),s=geo();drag=null;cv.setPointerCapture(e.pointerId);if(MEAS&&e.button!==2){MH=p;if(e.pointerType==='touch'){const ok=$('#mok');if(ok)ok.style.display='';draw()}else measPlace(p);return}PTR.set(e.pointerId,rawpos(e));if(PTR.size===2){const[a,b]=[...PTR.values()];pinch={d:Math.hypot(a[0]-b[0],a[1]-b[1]),z:ZM,mx:(a[0]+b[0])/2,my:(a[1]+b[1])/2,px:PX,py:PY};drag=null;return}if(e.button===2)return;if(e.button===1){drag=['p'];pan0=[...rawpos(e),PX,PY];return}
 if(mode==='m'){const m=hitM(p);if(m)drag=['m',m];else{drag=['p'];pan0=[...rawpos(e),PX,PY]}}else if(mode==='z'){const r=hitR(p),a=mt(p[0],s),b=mt(p[1],s);if(r)drag=['r',r,a-r.x,b-r.y];else{const n={n:'Zimmer',x:sn(a),y:sn(b),w:.5,h:.5};P.rooms.push(n);drag=['n',n,n.x,n.y]}}
 else{const d=hitD(p);if(d)d.o=d.o==='h'?'v':'h';else P.doors.push({x:sn(mt(p[0],s)),y:sn(mt(p[1],s)),o:'h'});save();draw()}});
cv.addEventListener('pointermove',e=>{if(MEAS){MH=pos(e);return}if(PTR.has(e.pointerId))PTR.set(e.pointerId,rawpos(e));if(pinch&&PTR.size>=2){const[a,b]=[...PTR.values()],d=Math.hypot(a[0]-b[0],a[1]-b[1]),nz=Math.max(.4,Math.min(8,pinch.z*d/pinch.d)),cx=(a[0]+b[0])/2,cy=(a[1]+b[1])/2;PX=cx-(pinch.mx-pinch.px)*nz/pinch.z;PY=cy-(pinch.my-pinch.py)*nz/pinch.z;ZM=nz;$('#zl').textContent=Math.round(ZM*100)+' %';draw();return}if(!drag)return;if(drag[0]==='p'){const r=rawpos(e);PX=pan0[2]+r[0]-pan0[0];PY=pan0[3]+r[1]-pan0[1];draw();return}const p=pos(e),s=geo(),a=mt(p[0],s),b=mt(p[1],s);if(drag[0]==='m'){const m=drag[1];if(free(m)){const pc=cm(m);m.ang=m.da=(Math.atan2(b-pc.y,a-pc.x)*180/Math.PI+360)%360}else{m.x=+a.toFixed(2);m.y=+b.toFixed(2)}}else if(drag[0]==='r'){drag[1].x=Math.max(0,sn(a-drag[2]));drag[1].y=Math.max(0,sn(b-drag[3]))}else{drag[1].w=Math.max(.5,sn(a-drag[2]));drag[1].h=Math.max(.5,sn(b-drag[3]))}draw()});
let mv0=null;cv.addEventListener('pointerdown',e=>{mv0=[e.clientX,e.clientY]},true);
function recBar(pr,gone,txt,w){const N=12,full=Math.round(pr/100*N),mix=(a,b,k)=>a.map((v,i)=>Math.round(v+(b[i]-v)*k)),A=[229,72,77],B=[245,184,0],C=[22,163,74];let h='<div style="display:flex;gap:3px;'+(w?'max-width:'+w+'px;':'')+'margin:6px 0 2px">';for(let i=0;i<N;i++){const t=i/(N-1),c=t<.5?mix(A,B,t*2):mix(B,C,(t-.5)*2),on=i<full;h+='<span style="flex:1;height:'+(on?18:12)+'px;align-self:flex-end;border-radius:4px;background:rgba('+c.join(',')+','+(on?(gone?.5:1):.22)+')"></span>'}return h+'</div><div style="display:flex;justify-content:space-between;font-size:11px;color:#6B7A99"><span>schlecht</span><b style="color:#0F1F3D;font-size:13px">'+txt+'</b><span>sehr gut</span></div>'}
function sigBar(r,gone,w){if(r==null)return '';const pr=Math.max(0,Math.min(100,Math.floor((r+100)*100/60)));return recBar(pr,gone,(gone?'zuletzt ':'')+r+' dBm',w)}
function minfo(m){const f=F.find(y=>y.key===m.key);$('#mi').innerHTML=(f&&f.neu?'<span style="color:#B45309;font-weight:700">★ NEU GEFUNDEN</span><br>':'')+'<b>'+m.label+'</b><br>'+(f?(f.typ==='wlan'?'WLAN':'Bluetooth')+' · '+f.mac+(f.vendor?' · '+f.vendor:'')+'<br>'+(f.in_range?f.rssi+' dBm · ca. '+dist(f).toFixed(1)+' m vom '+refn(m)+'<br>Signalqualität '+qp(f.rssi)+' % ('+qw(qp(f.rssi))[0]+') – daraus wird die Reichweite berechnet'+(m.pin?'<br>📌 angepinnt – fester Wegpunkt':f&&NCAL[f.typ==='wlan'?'wlan':'ble']?'<br>Entfernung abgeglichen mit '+NCAL[f.typ==='wlan'?'wlan':'ble']+' angepinnten Gerät(en), Faktor '+CAL[f.typ==='wlan'?'wlan':'ble'].toFixed(2):'')+(free(m)&&m.ang!=null?'<br>Richtung ca. '+comp(m.ang)+' (aus dem Grundriss geschätzt, neu bei jedem Suchlauf)':''):'außer Reichweite'+(f.last?' · zuletzt gesehen '+new Date(f.last*1000).toLocaleString('de-DE',{day:'2-digit',month:'2-digit',hour:'2-digit',minute:'2-digit'}):'')+(lastr(f)!=null?'<br>Letzte Signalstärke '+lastr(f)+' dBm ('+qp(lastr(f))+' %, '+qw(qp(lastr(f)))[0]+') → ca. '+dist(f).toFixed(1)+' m vom '+refn(m)+'<br>Steht auf der Karte dort, wo es zuletzt gemessen wurde':'')):'fester Punkt');$('#mi').innerHTML+=f&&(f.in_range||lastr(f)!=null)?sigBar(f.in_range?f.rssi:lastr(f),!f.in_range,260):'';$('#mi').innerHTML+=f?'<div style="display:flex;gap:6px;flex-wrap:wrap;margin-top:8px">'+(f.neu?'<button class="b" data-fa="ack" data-k="'+f.key+'">✓ Gesehen</button>':'')+'<button class="b" data-fa="watch" data-w="'+(f.watch?0:1)+'" data-k="'+f.key+'">'+(f.watch?'Nicht mehr überwachen':'👁 Überwachen')+'</button>'+(f.in_range?'<button class="b" data-fa="meas" data-k="'+f.key+'" style="background:#2F6BFF;color:#fff">📏 Einmessen (Standort anklicken)</button>':'')+'<button class="b" data-fa="pin" data-k="'+f.key+'">'+(m.pin?'📌 Pin lösen':'📌 Anpinnen (Wegpunkt)')+'</button><button class="b r" data-fa="vergessen" data-k="'+f.key+'" style="margin:0">🗑 Verwerfen</button></div>':''}
cv.addEventListener('pointerup',e=>{PTR.delete(e.pointerId);if(PTR.size<2)pinch=null;if(drag&&drag[0]==='p'){drag=null;return}if(drag){const tap=mv0&&Math.hypot(e.clientX-mv0[0],e.clientY-mv0[1])<5;if(drag[0]==='n')edit(drag[1]);if(drag[0]==='m'&&tap)minfo(drag[1]);save();draw()}drag=null});
cv.addEventListener('dblclick',e=>{if(mode==='z'){const r=hitR(pos(e));if(r){edit(r);save();draw()}}});
cv.addEventListener('contextmenu',e=>{e.preventDefault();if(MEAS){measEnd();return}const p=pos(e);if(mode==='m'){const m=hitM(p);if(m){minfo(m);ctx(m,e);return}}else if(mode==='z'){const r=hitR(p);if(r&&confirm('„'+r.n+'“ löschen?'))P.rooms=P.rooms.filter(y=>y!==r)}else{const d=hitD(p);if(d)P.doors=P.doors.filter(y=>y!==d)}save();draw();lists()});
function cen(){const r=P.rooms;if(!r.length)return[2,2];return[(Math.min(...r.map(a=>a.x))+Math.max(...r.map(a=>a.x+a.w)))/2,(Math.min(...r.map(a=>a.y))+Math.max(...r.map(a=>a.y+a.h)))/2]}
function tick(key,kind,label,on){const has=P.marks.filter(m=>m.key===key);if(on&&!has.length){const[c,d]=cen(),n=P.marks.length,mk={kind,key,label};if(kind!=='ble'&&kind!=='wlan'){mk.x=+(c+(n%5-2)*1.5).toFixed(2);mk.y=+(d+Math.floor(n/5)*.9-.6).toFixed(2)}P.marks.push(mk);found[key]=Date.now()}else if(!on)P.marks=P.marks.filter(m=>m.key!==key);save();draw()}
function lists(){const have=new Set(P.marks.map(m=>m.key));$('#fx').innerHTML=FIX.map(f=>`<label><input type="checkbox" data-k="${f[0]}" data-t="${f[0]}" data-l="${f[1]}" ${have.has(f[0])?'checked':''}>${f[1]}</label>`).join('');
 const pkk=new Set(P.marks.filter(m=>m.pin&&m.key).map(m=>m.key)),gr=f=>pkk.has(f.key)?0:f.neu?1:f.watch?2:3,GT=['Angepinnt / fest','Neu gefunden','Überwacht','Übrige'],fs=[...F].sort((a,b)=>gr(a)-gr(b)||(b.in_range-a.in_range)||((b.rssi??-999)-(a.rssi??-999))).slice(0,80);let lastg=-1;$('#fl').innerHTML=fs.map(f=>(gr(f)!==lastg?(lastg=gr(f),'<div style="font-weight:700;margin:8px 0 2px;color:#1E4FD8">'+GT[lastg]+'</div>'):'')+`<label><input type="checkbox" data-k="${f.key}" data-t="${f.typ==='wlan'?'wlan':'ble'}" data-l="${(f.anzeige||'').replace(/"/g,'')}" ${have.has(f.key)?'checked':''}>${f.typ==='wlan'?'WLAN':'BT'} ${(f.anzeige||'').replace(/</g,'&lt;').slice(0,28)}${f.in_range?'':' (weg)'}</label>`).join('')||'<div class="h">Noch nichts gefunden.</div>'}
function ctx(m,e){const f=F.find(y=>y.key===m.key);let d=document.getElementById('cx');if(d)d.remove();d=document.createElement('div');d.id='cx';d.style.cssText='position:fixed;z-index:9;background:#fff;border:1px solid #DCE6F7;border-radius:12px;box-shadow:0 8px 24px #0002;padding:6px;min-width:190px;left:'+Math.min(e.clientX,innerWidth-210)+'px;top:'+Math.min(e.clientY,innerHeight-220)+'px';const it=(t,fn)=>{const b=document.createElement('div');b.textContent=t;b.style.cssText='padding:8px 10px;border-radius:8px;cursor:pointer;font-weight:600';b.onmouseenter=()=>b.style.background='#E8F0FF';b.onmouseleave=()=>b.style.background='';b.onclick=()=>{d.remove();fn()};d.appendChild(b)};const act=(a,w)=>fetch('/api/funk/act',{method:'POST',body:JSON.stringify({aktion:a,key:m.key,wert:w})}).then(pf);it('ℹ  Info anzeigen',()=>minfo(m));if(f){if(f.neu)it('✓  Gesehen',()=>act('ack'));it(f.watch?'Nicht mehr überwachen':'👁  Überwachen',()=>act('watch',!f.watch));if(f&&f.in_range)it('📏  Einmessen (Standort anklicken)',()=>measStart(m.key));if(m.kind==='wlan'&&!m.pin)it(bound(m)?'Frei bewegen statt am Router':'Vom Router ausgehend anzeigen',()=>{m.router=!bound(m);delete m.ang;delete m.da;delete m.x;delete m.y;save();draw()});it(m.pin?'📌  Pin lösen':'📌  Anpinnen (fester Wegpunkt)',()=>pin(m.key));it('🗑  Verwerfen',()=>{act('vergessen');P.marks=P.marks.filter(q=>q!==m);save();draw();lists();$('#mi').textContent='Verworfen.'})}it('Von der Karte nehmen',()=>{P.marks=P.marks.filter(q=>q!==m);save();draw();lists()});document.body.appendChild(d);setTimeout(()=>document.addEventListener('click',()=>d.remove(),{once:true}),0)}
function wlist(){const pk=new Set(P.marks.filter(m=>m.pin&&m.key).map(m=>m.key)),nw=DEV.filter(f=>f.neu&&!pk.has(f.key)),pf=DEV.filter(f=>pk.has(f.key)),ws=DEV.filter(f=>f.watch&&!f.neu&&!pk.has(f.key)),ip=SD,nm=f=>(f.anzeige||'').replace(/</g,'&lt;').slice(0,22);
 const row=(f,bg)=>`<div class="wi" data-s="${f.key}" style="padding:6px 8px;margin:3px 0;border-radius:10px;background:${bg};cursor:pointer"><b>${f.typ==='wlan'?'WLAN':'BT'} ${nm(f)}</b><br><span style="font-size:12px;color:${f.in_range?'#15803D':'#8A97AD'}">${f.in_range?'ca. '+dist(f).toFixed(1)+' m · '+f.rssi+' dBm · '+qp(f.rssi)+' % '+qw(qp(f.rssi))[0]:gt(f)}</span><button class="pn" data-p="${f.key}" style="float:right;border:0;border-radius:8px;background:#fff;padding:3px 8px;cursor:pointer">${(P.marks.find(q=>q.key===f.key)||{}).pin?'📌':'📍'}</button></div>`;
 let h='';if(nw.length)h+='<h3 style="color:#B45309">Neu gefunden ('+nw.length+')</h3>'+nw.slice(0,12).map(f=>`<div class="wi" data-s="${f.key}" style="padding:6px 8px;margin:3px 0;border-radius:10px;background:#FFF4DF;cursor:pointer"><b>${f.typ==='wlan'?'WLAN':'BT'} ${nm(f)}</b><br><span style="font-size:12px;color:#5B6B86">${f.in_range?'ca. '+dist(f).toFixed(1)+' m vom '+(f.typ==='wlan'?'Router':'PC'):gt(f)}</span> <button class="ack" data-a="${f.key}" style="float:right;border:0;border-radius:8px;background:#E8F0FF;color:#1E4FD8;font-weight:700;padding:3px 8px">Gesehen</button></div>`).join('');
 h+='<h3>Überwacht ('+ws.length+')</h3>'+(ws.length?'':'<div class="h">Noch keins überwacht – in der Funk-Umgebung den Stern setzen.</div>')+ws.map(f=>row(f,'#EAF1FF')).join('');
 h+='<h3>Angepinnt / feste Geräte ('+pf.length+')</h3>'+(pf.length?'':'<div class="h">Noch nichts angepinnt – 📍 antippen, dann ist das Gerät fest.</div>')+pf.map(f=>row(f,'#E4F4EA')).join('');
 h+='<h3>Geräte ('+ip.length+')</h3>'+ip.map(d=>`<div class="wi" data-ip="${d.ip}" style="display:flex;gap:8px;align-items:center;padding:5px 8px;margin:3px 0;border-radius:10px;background:#F3F7FD;cursor:pointer"><span style="width:10px;height:10px;border-radius:5px;background:${d.status==='EIN'?'#1E9E5A':d.status==='AUS'?'#D93A4B':'#8A97AD'}"></span><span><b>${(d.name||d.ip).replace(/</g,'&lt;').slice(0,22)}</b><br><span style="font-size:11px;color:#5B6B86">${d.ip}</span></span></div>`).join('');if(h!==wlist.sg){wlist.sg=h;$('#wl').innerHTML=h}}
let SD=[];
document.addEventListener('contextmenu',e=>{const w=e.target.closest('.wi[data-s]');if(!w)return;e.preventDefault();pin.last=w.dataset.s;let mk=P.marks.find(q=>q.key===w.dataset.s);if(!mk){const f=DEV.find(y=>y.key===w.dataset.s);if(f){tick(f.key,f.typ==='wlan'?'wlan':'ble',f.anzeige||f.key,true);mk=P.marks.find(q=>q.key===f.key)}}if(mk){minfo(mk);ctx(mk,e)}});
document.addEventListener('click',e=>{const pn=e.target.closest('.pn');if(pn){pin(pn.dataset.p);return}const ak=e.target.closest('.ack');if(ak){fetch('/api/funk/act',{method:'POST',body:JSON.stringify({aktion:'ack',key:ak.dataset.a})}).then(pf);return}const w=e.target.closest('.wi');if(!w)return;if(w.dataset.s){const f=DEV.find(y=>y.key===w.dataset.s);if(f){if(!P.marks.some(m=>m.key===f.key))tick(f.key,f.typ==='wlan'?'wlan':'ble',f.anzeige||f.key,true);lists();const m=P.marks.find(y=>y.key===f.key);if(m)minfo(m)}}else if(w.dataset.ip){const d=SD.find(y=>y.ip===w.dataset.ip),has=P.marks.find(m=>m.key===d.ip);if(has)P.marks=P.marks.filter(m=>m!==has);else{const[c,e2]=cen(),n=P.marks.length;P.marks.push({kind:'ip',key:d.ip,label:d.name||d.ip,x:+(c+(n%5-2)*1.5).toFixed(2),y:+(e2+Math.floor(n/5)*.9-.6).toFixed(2)})}save();draw();lists()}});
$('#sv').onclick=()=>save();st();$('#zi').onclick=()=>zoomAt(cv.width/2,cv.height/2,1.3);$('#zo').onclick=()=>zoomAt(cv.width/2,cv.height/2,1/1.3);$('#zf').onclick=fitView;$('#rn').onclick=()=>{SW0={ble:Date.now(),wlan:Date.now()};LASTSCAN={ble:Date.now(),wlan:Date.now()};retarget();draw()};
$('#mi').addEventListener('click',e=>{const b=e.target.closest('[data-fa]');if(!b)return;const k=b.dataset.k,a=b.dataset.fa;if(a==='meas'){measStart(k);return}if(a==='pin'){pin(k);minfo(P.marks.find(q=>q.key===k));return}fetch('/api/funk/act',{method:'POST',body:JSON.stringify({aktion:a,key:k,wert:b.dataset.w==='1'})}).then(()=>{if(a==='vergessen'){P.marks=P.marks.filter(q=>q.key!==k);save();$('#mi').textContent='Verworfen.'}pf();lists()})});
document.addEventListener('change',e=>{const c=e.target;if(c.dataset&&c.dataset.k)tick(c.dataset.k,c.dataset.t,c.dataset.l,c.checked)});
$('#md').onclick=e=>{const b=e.target.closest('button');if(!b)return;mode=b.dataset.m;document.querySelectorAll('#md button').forEach(y=>y.classList.toggle('on',y===b));$('#hl').textContent=H[mode]};
$('#rad').onchange=e=>{RAD=e.target.checked;draw()};$('#cm').onclick=()=>{P.marks=[];save();draw();lists()};
$('#v').innerHTML='<option value="">Vorlage laden …</option>'+Object.keys(V).map(k=>`<option>${k}</option>`).join('');$('#v').onchange=e=>{const k=e.target.value;if(k&&confirm('Der jetzige Grundriss wird ersetzt (Markierungen bleiben). Weiter?')){const t=JSON.parse(JSON.stringify(V[k]));P.rooms=t.rooms;P.doors=t.doors;save();draw()}e.target.value=''};
$('#hl').textContent=H.m;
fetch('/api/wohnung').then(r=>r.json()).then(j=>{P=j&&j.rooms?j:{...JSON.parse(JSON.stringify(Object.values(V)[0])),marks:[]};P.doors=P.doors||[];P.marks=P.marks||[];draw();lists();const sk=new URLSearchParams(location.search).get('show');if(sk)setTimeout(()=>{const f=F.find(y=>y.key===sk);if(f&&!P.marks.some(m=>m.key===sk)){tick(sk,f.typ==='wlan'?'wlan':'ble',f.anzeige||sk,true);lists()}const m=P.marks.find(y=>y.key===sk);if(m)minfo(m)},700)});
function pf(){fetch('/api/funk').then(r=>r.json()).then(j=>{F=j.dev||[];DEV=F;CFG=j.cfg||{};for(const t of['ble','wlan']){const qt=Math.max(0,...Object.values(j.quellen||{}).filter(q=>(q.arten||[]).includes(t)).map(q=>q.zeit||0));if(SCT[t]!==null&&qt>SCT[t]){SW0[t]=Date.now();LASTSCAN[t]=Date.now();retarget(t)}SCT[t]=Math.max(SCT[t]||0,qt)}const nowIn=new Set(F.filter(f=>f.in_range).map(f=>f.key));if(seen)nowIn.forEach(k=>{if(!seen.has(k)&&P.marks.some(m=>m.key===k))found[k]=Date.now()});seen=nowIn;calib();let ch=false;for(const f of F){if((f.watch||f.neu)&&!P.marks.some(m=>m.key===f.key)){P.marks.push({kind:f.typ==='wlan'?'wlan':'ble',key:f.key,label:f.anzeige||f.key,auto:true});ch=true}}for(const m of P.marks){const ff=F.find(y=>y.key===m.key);if(ff&&ff.anzeige&&m.label!==ff.anzeige&&(m.kind==='ble'||m.kind==='wlan')){m.label=ff.anzeige;ch=true}if(m.kind==='ble'&&!m.pin&&!m.lgdone&&/(^|[^a-z])lg([^a-z]|$)|webos/i.test(m.label||'')){const f=F.find(y=>y.key===m.key),[mx,my]=mpos(m,f);if(mx!=null){m.x=+mx.toFixed(2);m.y=+my.toFixed(2);m.pin=true;m.lgdone=true;delete m.ang;delete m.da;ch=true}}}if(j.dev){const keep=P.marks.filter(m=>!((m.kind==='ble'||m.kind==='wlan')&&m.key&&!m.pin&&!F.some(f=>f.key===m.key)));if(keep.length!==P.marks.length){P.marks=keep;ch=true}}if(ch){calib();save()}lists();wlist();draw()}).catch(()=>{});fetch('/api/state').then(r=>r.json()).then(j=>{SD=(j.devices||[]).slice().sort((a,b)=>(a.status!=='AUS')-(b.status!=='AUS')||String(a.name||a.ip).localeCompare(String(b.name||b.ip)));wlist()}).catch(()=>{})}pf();setInterval(pf,5000);
</script></body></html>"""

DESKTOP_HTML = r"""<!doctype html><html lang="de" data-theme="warm"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><link rel="icon" href="/icon.png"><title>IP Monitor</title>
<style>
:root{--bg:#FBF6EE;--card:#fff;--ink:#2B2118;--mut:#7A6A5C;--line:#EFE6D8;--acc:#F2643D;--accfg:#fff;--on:#4C9A5F;--onbg:#E8F3EA;--off:#F2643D;--offbg:#FCE6DF;--h1:#F2643D;--h1fg:#fff;--h2:#2B2118;--h2fg:#FBF6EE;--h3:#F3E7D3;--h3fg:#2B2118;--num:Georgia,serif;--r:18px}
[data-theme=blau]{--bg:#EAF0FB;--card:#fff;--ink:#14213D;--mut:#5B6B8C;--line:#E3EAF6;--acc:#2358E8;--accfg:#fff;--on:#16A34A;--onbg:#E3F6EC;--off:#E5484D;--offbg:#FDECEC;--h1:#2358E8;--h1fg:#fff;--h2:#14213D;--h2fg:#fff;--h3:#DCE7FF;--h3fg:#14213D;--num:"Segoe UI",system-ui,sans-serif}
[data-theme=dunkel]{--bg:#0B1630;--card:#13224A;--ink:#E8EEFB;--mut:#8EA0C6;--line:#1E315F;--acc:#3B82F6;--accfg:#fff;--on:#34D399;--onbg:#12331F;--off:#FB7185;--offbg:#3A1620;--h1:#2358E8;--h1fg:#fff;--h2:#0F1D40;--h2fg:#E8EEFB;--h3:#17254A;--h3fg:#E8EEFB;--num:"Segoe UI",system-ui,sans-serif}
[data-theme=graphit]{--bg:#16181D;--card:#1F2229;--ink:#E6E8EC;--mut:#8B93A1;--line:#2B2F38;--acc:#F5A524;--accfg:#16181D;--on:#3FA66B;--onbg:#17301F;--off:#E5534B;--offbg:#3A1D1B;--h1:#F5A524;--h1fg:#16181D;--h2:#2A2E37;--h2fg:#E6E8EC;--h3:#262A31;--h3fg:#E6E8EC;--num:"Segoe UI",system-ui,sans-serif}
[data-theme=wald]{--bg:#EEF3EC;--card:#fff;--ink:#1B2B20;--mut:#5E7366;--line:#E1EBE2;--acc:#2F7D4F;--accfg:#fff;--on:#2F7D4F;--onbg:#E1F1E6;--off:#C2410C;--offbg:#FBE7DC;--h1:#2F7D4F;--h1fg:#fff;--h2:#1B2B20;--h2fg:#EEF3EC;--h3:#DCEBDD;--h3fg:#1B2B20;--num:Georgia,serif}
[data-theme=flieder]{--bg:#F3EFFA;--card:#fff;--ink:#231A3A;--mut:#6B5F8A;--line:#E8E1F5;--acc:#7C3AED;--accfg:#fff;--on:#0F9D58;--onbg:#E2F5EA;--off:#E11D48;--offbg:#FDE7EC;--h1:#7C3AED;--h1fg:#fff;--h2:#231A3A;--h2fg:#F3EFFA;--h3:#E6DCFA;--h3fg:#231A3A;--num:"Segoe UI",system-ui,sans-serif}
*{box-sizing:border-box}html,body{height:100%;margin:0}body{background:var(--bg);color:var(--ink);font:12px "Segoe UI",system-ui,sans-serif;display:flex;overflow:hidden}
button{font:inherit;color:inherit;cursor:pointer}
#rail{width:58px;flex:none;display:flex;flex-direction:column;align-items:center;gap:4px;padding:12px 0}
#rail .n{width:38px;height:38px;border:0;border-radius:50%;background:transparent;color:var(--mut);display:flex;align-items:center;justify-content:center;position:relative}
#rail .n:hover{background:var(--line)}#rail .n[aria-current=page]{background:var(--acc);color:var(--accfg)}
#rail .b{position:absolute;top:2px;right:0;background:var(--off);color:#fff;border-radius:8px;padding:0 4px;font-size:9px;font-weight:700}
#main{flex:1;min-width:0;padding:12px 12px 12px 0;display:flex;flex-direction:column;overflow:hidden}
.v{display:none;flex:1;min-height:0}.v.on{display:flex;flex-direction:column}
.grid{display:grid;grid-template-columns:repeat(4,minmax(0,1fr));grid-template-rows:auto minmax(0,1fr) auto;gap:8px;flex:1;min-height:0}
.t{background:var(--card);border-radius:var(--r);padding:12px 14px;min-height:0;overflow:hidden;display:flex;flex-direction:column}
.t h3{margin:0 0 6px;font-size:12.5px}.big{font-family:var(--num);font-size:42px;line-height:1}
.hero{min-height:92px}.s{color:var(--mut)}
.chips{display:flex;flex-wrap:wrap;gap:4px;overflow:auto;align-content:flex-start}
.chip{border:0;display:inline-flex;align-items:center;gap:5px;border-radius:12px;padding:3px 9px;font-weight:600;max-width:100%}
.chip.EIN{background:var(--onbg)}.chip.AUS{background:var(--offbg)}.chip.bl{outline:2px solid var(--acc)}
.chip i,.dot{width:7px;height:7px;border-radius:50%;flex:none;display:inline-block}.EIN i,.dot.EIN{background:var(--on)}.AUS i,.dot.AUS{background:var(--off)}
.chip span{white-space:nowrap;overflow:hidden;text-overflow:ellipsis}
.ev{line-height:1.75;overflow:auto}.ev b.AUS{color:var(--off)}.ev b.EIN{color:var(--on)}.ev b.NEU{color:var(--acc)}
.btn{border:0;border-radius:10px;padding:5px 12px;font-weight:700;background:var(--acc);color:var(--accfg)}.btn.g{background:var(--line);color:var(--ink)}
.page{background:var(--card);border-radius:var(--r);padding:12px 14px;overflow:auto;flex:1;min-height:0}
.page h2{margin:0 0 8px;font-size:15px}table{border-collapse:collapse;width:100%}td,th{padding:5px 8px;border-top:1px solid var(--line);text-align:left;white-space:nowrap}th{color:var(--mut);font-weight:600;border:0}
iframe{border:0;width:100%;height:100%;border-radius:var(--r);background:var(--card)}
.th{display:grid;grid-template-columns:repeat(auto-fill,minmax(150px,1fr));gap:8px}
.sw{border:2px solid transparent;border-radius:14px;padding:8px;background:var(--bg);text-align:left}.sw[aria-pressed=true]{border-color:var(--acc)}
.sw .p{display:flex;height:26px;border-radius:8px;overflow:hidden;margin-bottom:6px}.sw .p i{flex:1}
#dlg{position:fixed;inset:0;background:rgba(0,0,0,.45);display:none;align-items:center;justify-content:center}#dlg.on{display:flex}
#dlg .box{background:var(--card);border-radius:var(--r);padding:16px 18px;width:340px;max-width:92vw}
input{font:inherit;color:var(--ink);background:var(--bg);border:1px solid var(--line);border-radius:9px;padding:5px 9px;width:100%}
.hist{display:flex;align-items:flex-end;gap:2px;height:30px;margin:8px 0}.hist i,.bars i{flex:1;border-radius:2px;background:var(--on);min-height:3px}.hist i.z,.bars i.z{background:var(--off)}.hist i.e,.bars i.e{background:var(--line)}.bars{display:flex;align-items:flex-end;gap:2px;height:20px;width:84px}.bars i{width:5px;flex:none}.pb{height:6px;border-radius:4px;background:var(--line);width:70px;overflow:hidden;display:inline-block;vertical-align:middle}.pb i{display:block;height:100%;background:var(--on)}tr[data-ip]{cursor:pointer}tr[data-ip]:hover td{background:var(--bg)}.hd{display:flex;align-items:center;gap:8px;margin-bottom:6px}.hd h3{margin:0;flex:1}
.sg{display:flex;align-items:flex-end;gap:2px;height:13px}.sg i{width:3px;background:var(--line);display:block}.sg i.f{background:var(--acc)}
@media(max-width:760px){.grid{grid-template-columns:repeat(2,minmax(0,1fr))}.grid>.t{grid-column:auto!important;grid-row:auto!important}body{overflow:auto}}
body.dicht .t{padding:8px 10px}body.dicht .big{font-size:32px}body.dicht .hero{min-height:70px}body.dicht{font-size:11px}
</style></head><body>
<nav id="rail" aria-label="Hauptmenü"></nav>
<div id="main">
<section class="v on" id="v-home"><div class="grid">
<div class="t hero" style="background:var(--h1);color:var(--h1fg);grid-column:1"><div class="big" id="nOn">–</div>Geräte online</div>
<div class="t hero" style="background:var(--h2);color:var(--h2fg);grid-column:2"><div class="big" id="nOff">–</div>offline</div>
<div class="t hero" style="background:var(--h3);color:var(--h3fg);grid-column:3/5"><h3 id="gr">IP Monitor</h3><div id="gs" class="s">Lade …</div></div>
<div class="t" style="grid-column:1/3"><div class="hd"><h3>Alle Geräte</h3><button class="btn g" id="erw">Erweitern ▸</button></div><div class="chips" id="chips"></div></div>
<div class="t" style="grid-column:3/5"><h3>Zuletzt</h3><div class="ev" id="ev"></div></div>
<div class="t" style="grid-column:1"><h3>Funk</h3><div class="s" id="fk">–</div></div>
<div class="t" style="grid-column:2"><h3>Tempo</h3><div class="big" style="font-size:24px" id="sp">–</div><div class="s" id="sp2"></div></div>
<div class="t" style="grid-column:3/5"><h3>PC Steuerung</h3><div class="s" id="pcs">–</div></div>
</div></section>
<section class="v" id="v-liste"><div class="page"><h2>Alle Geräte</h2><table id="ld"></table></div></section>
<section class="v" id="v-verlauf"><div class="page"><h2>Verlauf</h2><table id="lg"></table></div></section>
<section class="v" id="v-funk"><div class="page"><h2>Funk und Bluetooth</h2><table id="fl"></table></div></section>
<section class="v" id="v-speed"><div class="page"><h2>Geschwindigkeit</h2><div class="big" id="sp3">–</div><p class="s" id="sp4"></p><button class="btn" id="spgo">Test starten</button></div></section>
<section class="v" id="v-wohnung"></section><section class="v" id="v-wecken"></section><section class="v" id="v-pc"></section><section class="v" id="v-monitor"></section>
<section class="v" id="v-einst"><div class="page"><h2>Aussehen</h2><div class="th" id="themes"></div>
<h2 style="margin-top:14px">Dichte</h2><div style="display:flex;gap:6px"><button class="btn g" id="dk">Kompakt</button><button class="btn g" id="dn">Normal</button></div>
<h2 style="margin-top:14px">Verbindung</h2><p class="s" id="info"></p></div></section>
</div>
<div id="dlg" role="dialog" aria-modal="true"><div class="box" id="box"></div></div>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
const IC={home:'M3 5h18v11H3zM8 20h8M12 16v4',liste:'M4 6h16M4 12h16M4 18h16',verlauf:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',funk:'M2 9a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0M12 19.5h.01',wohnung:'M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z',wecken:'M12 3v8M7 6a8 8 0 1 0 10 0',monitor:'M3 5h18v11H3zM8 20h8M12 16v4M9 9l2 2 4-4',pc:'M3 5h18v11H3zM8 20h8M7 10h3M13 10h4',speed:'M4 17a8 8 0 1 1 16 0M12 17l4-6',einst:'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M14 4v4M8 10v4'};
const NAV=[['home','Geräte'],['liste','Alle Geräte (Liste)'],['verlauf','Verlauf'],['funk','Funk'],['wohnung','Wohnung'],['wecken','Aufwecken'],['pc','PC Steuerung'],['monitor','Monitor optimieren'],['speed','Tempo'],['einst','Einstellungen']];
const FRAME={wohnung:'/wohnung',wecken:'/wecken',pc:'/pcsteuerung',monitor:'/pcsteuerung?bs=1'};
const THEMES=[['warm','Warm','#F2643D','#2B2118','#F3E7D3'],['blau','Blau-Weiß','#2358E8','#14213D','#DCE7FF'],['dunkel','Dunkel','#3B82F6','#0F1D40','#17254A'],['graphit','Graphit','#F5A524','#2A2E37','#262A31'],['wald','Wald','#2F7D4F','#1B2B20','#DCEBDD'],['flieder','Flieder','#7C3AED','#231A3A','#E6DCFA']];
const ls={get:k=>{try{return localStorage.getItem(k)}catch(e){return null}},set:(k,v)=>{try{localStorage.setItem(k,v)}catch(e){}}};
let S={devices:[],log:[]},F=null,PCS=[],cur='home',sel=null;
function theme(t){document.documentElement.dataset.theme=t;ls.set('ipm_theme',t);drawThemes()}
function dicht(on){document.body.classList.toggle('dicht',on);ls.set('ipm_dicht',on?'1':'0')}
function drawNav(){const bn=(S.devices||[]).filter(d=>d.status==='AUS').length;$('#rail').innerHTML=`<svg width="34" height="34" viewBox="0 0 32 32" role="img" aria-label="IP Monitor"><rect width="32" height="32" rx="9" fill="var(--acc)"/><circle cx="16" cy="16" r="9" fill="none" stroke="#fff" stroke-opacity=".5" stroke-width="1.6"/><circle cx="16" cy="16" r="4.5" fill="none" stroke="#fff" stroke-opacity=".8" stroke-width="1.6"/><path d="M16 16L24 9" stroke="#fff" stroke-width="2" stroke-linecap="round"/><circle cx="16" cy="16" r="1.8" fill="#fff"/><circle cx="24" cy="9" r="2.2" fill="#7CF0A8"/></svg><div style="height:8px"></div>`+NAV.map(n=>`<button class="n" data-v="${n[0]}" title="${n[1]}" aria-label="${n[1]}" ${cur===n[0]?'aria-current="page"':''}><svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${IC[n[0]]}"/></svg>${n[0]==='home'&&bn?`<span class="b">${bn}</span>`:''}</button>`).join('')}
$('#rail').onclick=e=>{const b=e.target.closest('[data-v]');if(b)go(b.dataset.v)};
function go(v){cur=v;document.querySelectorAll('.v').forEach(x=>x.classList.toggle('on',x.id==='v-'+v));if(FRAME[v]){const el=$('#v-'+v);if(!el.firstChild)el.innerHTML=`<iframe src="${FRAME[v]}" title="${v}"></iframe>`}drawNav();draw()}
const nm=d=>d.name||d.auto||d.ip;
function bars(h,c){h=(h||[]).slice(-12);const e=12-h.length;return Array(e).fill('<i class="e" style="height:30%"></i>').join('')+h.map(v=>`<i class="${v?'':'z'}" style="height:${v?Math.round(Math.max(35,Math.min(100,100-v/2))):100}%"></i>`).join('')}
function draw(){const D=S.devices||[],on=D.filter(d=>d.status==='EIN').length,off=D.filter(d=>d.status==='AUS').length;
 $('#nOn').textContent=on;$('#nOff').textContent=off;const h=new Date().getHours();
 $('#gr').textContent=h<11?'Guten Morgen':h<18?'Guten Tag':'Guten Abend';
 const bl=D.filter(d=>d.blink).length;$('#gs').textContent=off?`${off} Gerät${off>1?'e sind':' ist'} offline, ${on} online.`+(bl?` ${bl} neue Meldung${bl>1?'en':''}.`:''):'Alles ruhig im Netz. Alle überwachten Geräte sind online.';
 const o={AUS:0,EIN:1};$('#chips').innerHTML=[...D].sort((a,b)=>(o[a.status]??2)-(o[b.status]??2)||nm(a).localeCompare(nm(b))).map(d=>`<button class="chip ${d.status||''} ${d.blink?'bl':''}" data-ip="${esc(d.ip)}" title="${esc(d.ip)}"><i></i><span>${esc(nm(d))}</span></button>`).join('')||'<span class="s">Noch keine Geräte.</span>';
 $('#ev').innerHTML=(S.log||[]).slice(0,7).map(r=>`<div><b class="${esc(r[3])}">${esc(r[3])}</b> ${esc(String(r[0]).slice(-8,-3)||r[0])} · ${esc(r[2]||r[1])}</div>`).join('')||'<span class="s">Noch keine Ereignisse.</span>';
 if(F){const w=(F.dev||[]).filter(x=>!x.anonym).sort((a,b)=>(b.rssi??-999)-(a.rssi??-999));$('#fk').innerHTML=w.slice(0,3).map(x=>`${esc(x.anzeige||x.name)} ${x.rssi??''}`).join('<br>')||'Keine Funde';
  if(cur==='funk')$('#fl').innerHTML='<tr><th>Name</th><th>Art</th><th>Signal</th></tr>'+w.map(x=>`<tr><td>${esc(x.anzeige||x.name)}</td><td>${x.typ==='ble'?'Bluetooth':'WLAN'}</td><td>${x.rssi??'–'} dBm</td></tr>`).join('')}
 if(cur==='liste')$('#ld').innerHTML='<tr><th></th><th>Name</th><th>IP</th><th>Status</th><th>Seit</th><th>Antwort</th><th>Erreichbar</th><th>Verlauf</th></tr>'+[...D].sort((a,b)=>(o[a.status]??2)-(o[b.status]??2)||nm(a).localeCompare(nm(b))).map(d=>`<tr data-ip="${esc(d.ip)}"><td><span class="dot ${d.status||''}"></span></td><td><b>${esc(nm(d))}</b></td><td class="s">${esc(d.ip)}</td><td><b style="color:var(--${d.status==='EIN'?'on':'off'})">${esc(d.status||'–')}</b></td><td>${esc(d.dauer||'')}</td><td>${d.ms?d.ms+' ms':'–'}</td><td>${d.verf!=null?`<span class="pb"><i style="width:${d.verf}%"></i></span> ${d.verf} %`:'–'}</td><td><div class="bars">${bars(d.hist)}</div></td></tr>`).join('');
 if(cur==='verlauf')$('#lg').innerHTML='<tr><th>Zeit</th><th>Gerät</th><th>Ereignis</th><th>Hinweis</th></tr>'+(S.log||[]).map(r=>`<tr><td>${esc(r[0])}</td><td>${esc(r[2]||r[1])}</td><td><b class="${esc(r[3])}" style="color:var(--${r[3]==='AUS'?'off':'on'})">${esc(r[3])}</b></td><td class="s">${esc(r[4])}</td></tr>`).join('');
 $('#pcs').innerHTML=PCS.length?PCS.map(p=>`${esc(p.name)} · ${esc(p.ip)}`).join('<br>'):'Noch kein PC verbunden. Im Menü „PC Steuerung“ einrichten.';
 drawNav()}
function spd(j){const t=j.state==='fertig'?`${j.down??'–'} Mbit/s`:j.state==='laeuft'?'läuft …':'–';$('#sp').textContent=t;$('#sp3').textContent=t;const d=j.state==='fertig'?`↑ ${j.up??'–'} · Ping ${j.ping??'–'} ms`:(j.phase||j.fehler||'');$('#sp2').textContent=d;$('#sp4').textContent=d}
function drawThemes(){const c=ls.get('ipm_theme')||'warm';$('#themes').innerHTML=THEMES.map(t=>`<button class="sw" data-t="${t[0]}" aria-pressed="${c===t[0]}"><div class="p"><i style="background:${t[2]}"></i><i style="background:${t[3]}"></i><i style="background:${t[4]}"></i></div><b>${t[1]}</b></button>`).join('')}
$('#themes').onclick=e=>{const b=e.target.closest('[data-t]');if(b)theme(b.dataset.t)};$('#dk').onclick=()=>dicht(true);$('#dn').onclick=()=>dicht(false);
async function J(u,b){const r=await fetch(u,b?{method:'POST',body:JSON.stringify(b)}:{});if(r.status===401)throw 401;return r.json()}
async function tick(){try{S=await J('/api/state');draw();$('#info').textContent='Verbunden mit '+location.host}catch(e){$('#gs').textContent=e===401?'Nicht angemeldet. Bitte das Programm neu starten oder den Zugangscode in den Einstellungen prüfen.':'Keine Verbindung zum Server.'}}
async function slow(){try{F=await J('/api/funk')}catch(e){}try{spd(await J('/api/speedtest'))}catch(e){}try{PCS=(await J('/api/pcs')).pcs||[]}catch(e){}draw()}
$('#spgo').onclick=async()=>{try{await J('/api/speedtest',{});spd({state:'laeuft'})}catch(e){}};
function openDev(ip){const d=S.devices.find(x=>x.ip===ip);if(!d)return;
 const h=bars(d.hist);
 $('#box').innerHTML=`<div style="display:flex;align-items:center;gap:8px"><span class="dot ${d.status||''}"></span><b style="font-size:15px;flex:1">${esc(nm(d))}</b><button class="btn g" id="x">Schließen</button></div><p class="s">${esc(d.ip)} · ${d.status==='EIN'?'online':'offline'}${d.dauer?' seit '+esc(d.dauer):''}${d.ms?' · '+d.ms+' ms':''}${d.verf!=null?' · '+d.verf+' % erreichbar':''}</p><div class="hist" aria-label="Verlauf">${h}</div><label class="s" for="rn">Name</label><input id="rn" value="${esc(d.name)}" placeholder="${esc(d.auto||d.ip)}"><div style="display:flex;gap:6px;margin-top:10px"><button class="btn" id="sv">Speichern</button>${d.blink?'<button class="btn g" id="ak">Blinken beenden</button>':''}</div>`;
 $('#dlg').classList.add('on');$('#x').onclick=()=>$('#dlg').classList.remove('on');
 $('#sv').onclick=async()=>{await J('/api/rename',{ip:d.ip,name:$('#rn').value});$('#dlg').classList.remove('on');tick()};
 if($('#ak'))$('#ak').onclick=async()=>{await J('/api/ack',{ip:d.ip});$('#dlg').classList.remove('on');tick()}};
$('#chips').onclick=e=>{const b=e.target.closest('[data-ip]');if(b)openDev(b.dataset.ip)};document.addEventListener('click',e=>{const r=e.target.closest('tr[data-ip]');if(r)openDev(r.dataset.ip)});$('#erw').onclick=()=>go('liste');
$('#dlg').onclick=e=>{if(e.target.id==='dlg')$('#dlg').classList.remove('on')};
document.addEventListener('keydown',e=>{if(e.key==='Escape')$('#dlg').classList.remove('on')});
theme(ls.get('ipm_theme')||'warm');dicht(ls.get('ipm_dicht')!=='0');drawNav();go('home');tick();slow();setInterval(tick,4000);setInterval(slow,15000);
</script></body></html>
"""

MOBILE_HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover"><meta name="theme-color" content="#EEF2FA"><link rel="icon" href="/icon.png"><title>IP Monitor</title>
<style>
*{box-sizing:border-box}html,body{margin:0;height:100%}
body{background:#EEF2FA;color:#14213D;font-family:system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;-webkit-tap-highlight-color:transparent}
button{font:inherit;color:inherit;border:0;background:none;padding:0;cursor:pointer;text-align:left}
button:focus-visible,a:focus-visible{outline:3px solid #7C9DFF;outline-offset:2px}
#app{height:100%;height:100dvh;display:flex;flex-direction:column;max-width:560px;margin:0 auto;position:relative;overflow:hidden}
header{flex:none;display:flex;align-items:center;justify-content:space-between;padding:calc(env(safe-area-inset-top) + 18px) 18px 8px 22px}
h1{margin:0;font-size:30px;line-height:1.05;font-weight:800}.sub{font-size:13px;color:#51607E;margin-top:3px}
#mbtn{height:48px;padding:0 16px 0 18px;border-radius:24px;background:#14213D;color:#fff;display:flex;align-items:center;gap:10px;font-weight:700;font-size:15px}
main{flex:1;overflow:auto;padding:6px 16px 12px;display:flex;flex-direction:column;gap:10px;-webkit-overflow-scrolling:touch}
.row{flex:none;display:flex;align-items:center;gap:14px;width:100%;background:#fff;border-radius:20px;padding:12px 14px 12px 12px;min-height:70px;box-shadow:0 2px 10px rgba(20,33,61,.07)}
.chip{width:46px;height:46px;border-radius:50%;display:flex;align-items:center;justify-content:center;font-weight:800;font-size:13px;flex:none;background:#E3E8F2;color:#51607E}
.chip.on{background:#CFF1DF;color:#08502B}.chip.off{background:#FAD3D6;color:#8E1820}
.chip.blink{animation:blinkx 1s ease-in-out infinite;box-shadow:0 0 0 3px currentColor}
@keyframes blinkx{0%,100%{opacity:1}50%{opacity:.18}}
@media (prefers-reduced-motion:reduce){.chip.blink{animation:none;outline:3px solid currentColor;outline-offset:3px}.sheet,.veil{transition:none!important}}
.nm{font-weight:700;font-size:16px;overflow:hidden;text-overflow:ellipsis;white-space:nowrap}.ip{font-family:ui-monospace,Consolas,monospace;font-size:13px;color:#51607E}
.when{font-size:12px;color:#51607E;text-align:right;max-width:118px;line-height:1.3;flex:none}
footer{flex:none;padding:10px 16px calc(env(safe-area-inset-bottom) + 16px);background:linear-gradient(180deg,rgba(238,242,250,0),#EEF2FA 28%)}
.info{display:flex;align-items:center;gap:12px;min-height:84px;border-radius:22px;padding:12px 14px 12px 16px;text-decoration:none;color:inherit}
.info.neu{background:linear-gradient(135deg,#FFE9A8,#FFD27A);box-shadow:0 8px 22px rgba(140,90,0,.22)}.info.none{background:#fff;border:2px solid #BFE7D2}
.info b{display:block;font-weight:800;font-size:16px}.info small{display:block;font-size:13px;margin-top:2px}
.neu b{color:#3F2A00}.neu small{color:#664500}.none b{color:#0A4A2A}.none small{color:#2C6A4A}
#seen{background:#3F2A00;color:#fff;font-weight:700;font-size:14px;padding:0 16px;border-radius:14px;min-height:46px;flex:none}
.tick{width:40px;height:40px;border-radius:50%;background:#1E9E5C;display:flex;align-items:center;justify-content:center;flex:none}
.veil{position:absolute;inset:0;background:rgba(20,33,61,.5);z-index:3;opacity:0;pointer-events:none;transition:opacity .3s ease}
.sheet{position:absolute;top:0;bottom:0;right:0;width:min(318px,88%);background:#F7F9FD;z-index:4;border-radius:28px 0 0 28px;display:flex;flex-direction:column;box-shadow:-12px 0 44px rgba(20,33,61,.28);transform:translateX(105%);visibility:hidden;transition:transform .3s cubic-bezier(.2,.8,.2,1),visibility 0s linear .3s}
.open .veil{opacity:1;pointer-events:auto}.open .sheet{transform:none;visibility:visible;transition:transform .3s cubic-bezier(.2,.8,.2,1),visibility 0s}
.sh{flex:none;display:flex;align-items:center;justify-content:space-between;padding:calc(env(safe-area-inset-top) + 18px) 16px 8px 22px;font-weight:800;font-size:22px}
#x{width:46px;height:46px;border-radius:50%;background:#E3E9F6;display:flex;align-items:center;justify-content:center}
#menu{flex:1;overflow:auto;padding:4px 14px 16px;display:flex;flex-direction:column;gap:8px}
.g{flex:none;display:flex;align-items:center;gap:14px;min-height:56px;padding:0 14px;border-radius:18px;background:#fff;font-weight:700;font-size:16px;width:100%;box-shadow:0 1px 6px rgba(20,33,61,.07)}
.g.o{background:#14213D;color:#fff}.g .ic{width:34px;height:34px;border-radius:11px;background:#E8EEFB;display:flex;align-items:center;justify-content:center;flex:none}.g.o .ic{background:rgba(255,255,255,.16)}
.g .t{flex:1}.g .ch{transition:transform .2s}.g.o .ch{transform:rotate(180deg)}
.k{flex:none;display:flex;align-items:center;min-height:46px;margin:-2px 0 0 22px;padding:0 14px;border-radius:14px;background:#E8EEFB;font-size:15px;font-weight:500;color:#23324F;width:calc(100% - 22px)}
.sf{flex:none;padding:10px 22px calc(env(safe-area-inset-bottom) + 20px);font-size:13px;color:#51607E}
</style></head><body><div id="app">
<header><div><h1>Geräte</h1><div class="sub" id="cnt">lädt …</div></div>
<button id="mbtn" aria-label="Menü öffnen">Menü<svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M4 7h16M4 12h16M4 17h10"/></svg></button></header>
<main id="list"></main>
<footer id="foot"></footer>
<div class="veil" id="veil"></div>
<nav class="sheet" id="sheet" aria-label="Hauptmenü"><div class="sh">Menü<button id="x" aria-label="Menü schließen"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="#14213D" stroke-width="2.2" stroke-linecap="round" aria-hidden="true"><path d="M6 6l12 12M18 6L6 18"/></svg></button></div>
<div id="menu"></div><div class="sf" id="sf"></div></nav></div>
<script>
const $=s=>document.querySelector(s),esc=s=>String(s??'').replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]));
let S=null,NL=[],DISC=300,OPEN='geraete';
function fd(sec){sec=Math.max(0,Math.floor(sec));const d=Math.floor(sec/86400),h=Math.floor(sec%86400/3600),m=Math.floor(sec%3600/60),x=sec%60;return d?d+' Tg '+h+' Std':h?h+' Std '+m+' Min':m?m+' Min':x+' Sek'}
async function get(u){const r=await fetch(u);if(r.status===401){location.href='/';throw 0}return r.json()}
function ack(ip){try{fetch('/api/ack',{method:'POST',body:JSON.stringify({ip:ip}),keepalive:true})}catch(e){}}
function sub(d){const now=Date.now()/1000,st=d.stat||{};
 if(d.status==='EIN')return 'online seit '+fd(now-d.since);
 if(d.status==='AUS')return st.on_ts?'offline seit '+fd(now-d.since):'noch nie online';return 'wird geprüft …'}
function render(){if(!S)return;const D=S.devices.slice().sort((a,b)=>{const r=x=>x.status==='AUS'?0:x.status==='EIN'?1:2;return r(a)-r(b)||(b.blink?1:0)-(a.blink?1:0)||(a.name||a.auto||a.ip).localeCompare(b.name||b.auto||b.ip)});
 const up=D.filter(d=>d.status==='EIN').length,dn=D.filter(d=>d.status==='AUS').length;$('#cnt').textContent=up+' online · '+dn+' offline';document.title=(dn?'('+dn+' AUS) ':'')+'IP Monitor';
 const l=$('#list');if(l.dataset.sig===JSON.stringify(D.map(d=>[d.ip,d.status,d.blink,d.name,d.auto,Math.floor((Date.now()/1000-d.since)/60)])))return;
 l.dataset.sig=JSON.stringify(D.map(d=>[d.ip,d.status,d.blink,d.name,d.auto,Math.floor((Date.now()/1000-d.since)/60)]));
 l.innerHTML=D.length?D.map(d=>{const on=d.status==='EIN',off=d.status==='AUS';
  return `<button class="row" data-ip="${esc(d.ip)}" aria-label="${esc((d.name||d.auto||'Unbenannt')+', '+d.ip+', '+(on?'online':off?'offline':'wird geprüft')+(d.blink?', neu, zum Bestätigen antippen':''))}"><span class="chip ${on?'on':off?'off':''} ${d.blink?'blink':''}">${on?'EIN':off?'AUS':'…'}</span><span style="flex:1;min-width:0"><div class="nm">${esc(d.name||d.auto||'Unbenannt')}</div><div class="ip">${esc(d.ip)}</div></span><span class="when">${esc(sub(d))}</span></button>`}).join(''):'<div class="sub" style="padding:20px">Noch keine Geräte. Im Menü unter „Geräte“ eintragen.</div>'}
function renderInfo(){const nn=NL.filter(x=>x.neu),f=$('#foot');
 if(nn.length){const n=nn[0];f.innerHTML=`<div class="info neu"><a href="/?app=1#newcard" style="flex:1;min-width:0;text-decoration:none;color:inherit"><b>${nn.length===1?(n.wieder?'Gerät wieder neu da':'1 neues Gerät gefunden'):nn.length+' neue Geräte gefunden'}</b><small>${esc(n.name||n.ip)}${nn.length===1&&n.wieder?' · war schon mal vorhanden':''}${nn.length>1?' und '+(nn.length-1)+' weitere':''} · ${esc(n.zeit)}</small></a><button id="seen">Gesehen</button></div>`;
  $('#seen').onclick=async()=>{await fetch('/api/neu/ack',{method:'POST',body:JSON.stringify({all:true})});NL.forEach(x=>x.neu=false);renderInfo()}}
 else f.innerHTML=`<div class="info none"><span class="tick"><svg width="22" height="22" viewBox="0 0 24 24" fill="none" stroke="#fff" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M5 12.5l4.5 4.5L19 7.5"/></svg></span><div><b>Keine neuen Geräte gefunden</b><small>Suche automatisch alle ${DISC>=60?Math.round(DISC/60)+' Min.':DISC+' Sek.'}</small></div></div>`}
const IC={home:'M3 11l9-8 9 8v9a1 1 0 0 1-1 1h-5v-6H9v6H4a1 1 0 0 1-1-1z',dev:'M3 5h18v11H3zM8 20h8M12 16v4',clock:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18zM12 7v5l3 2',wifi:'M2 9a15 15 0 0 1 20 0M5.5 12.5a10 10 0 0 1 13 0M9 16a5 5 0 0 1 6 0M12 19.5h.01',bars:'M5 20V10M12 20V4M19 20v-7',set:'M4 6h10M18 6h2M4 12h4M12 12h8M4 18h12M20 18h0M14 4v4M8 10v4M16 16v4'};
const A='/?app=1';
const G=[{id:'start',t:'Übersicht',i:IC.home,go:'/m'},
 {id:'geraete',t:'Geräte',i:IC.dev,k:[['Alle Geräte','/m'],['Gerät hinzufügen',A+'#ips'],['Netz scannen',A+'#rangecard']]},
 {id:'verlauf',t:'Verlauf und Protokoll',i:IC.clock,k:[['Zuletzt online / offline',A+'#lastcard'],['Protokoll',A+'&log=1'],['Diagramme',A+'#chartcard']]},
 {id:'funk',t:'Funk-Umgebung',i:IC.wifi,k:[['WLAN-Netze',A+'#funkcard'],['Bluetooth-Geräte',A+'#funkcard'],['Wohnung (Grundriss)','/wohnung']]},
 {id:'wake',t:'PC aufwecken',i:'M12 3v8M7 6a8 8 0 1 0 10 0',go:'/wecken'},
 {id:'pcs',t:'PC Steuerung',i:'M3 5h18v11H3zM8 20h8M12 16v4M7 10h3M13 10h4',go:'/pcsteuerung'},
 {id:'mon',t:'Monitor optimieren',i:'M3 5h18v11H3zM8 20h8M12 16v4M9 9l2 2 4-4',go:'/pcsteuerung?bs=1'},
 {id:'traffic',t:'Datenverkehr',i:IC.bars,go:A+'#trf'},
 {id:'speed',t:'Geschwindigkeit (Up/Download)',i:IC.bars,go:'js:spd'},
 {id:'set',t:'Einstellungen',i:IC.set,k:[['Töne und Priorität',A+'&open=set#setcard'],['Meldungen (Push)',A+'&open=set#setcard'],['NAS: Zuhause / Unterwegs','js:app'],['Fingerabdruck beim Start an/aus','js:bio'],['Server aktualisieren','js:upd']]}];
function menu(){$('#menu').innerHTML=G.map(g=>{const o=OPEN===g.id,has=!!g.k;
 return `<button class="g ${o?'o':''}" data-g="${g.id}" ${has?`aria-expanded="${o}"`:''}><span class="ic"><svg width="20" height="20" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="1.9" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="${g.i}"/></svg></span><span class="t">${g.t}</span>${has?'<svg class="ch" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="M6 9l6 6 6-6"/></svg>':''}</button>`+(o&&has?g.k.map(k=>`<button class="k" data-go="${esc(k[1])}">${esc(k[0])}</button>`).join(''):'')}).join('')}
let SPD_EL=null,SPD_TM=null;
function spdBar(v,col){const N=12,f=v==null?0:Math.round(Math.min(1,Math.log10(1+v)/Math.log10(1001))*N),mix=(a,b,k)=>a.map((x,i)=>Math.round(x+(b[i]-x)*k)),A=[229,72,77],B=[245,184,0],C=[22,163,74];let h='<div style="display:flex;gap:3px;margin:6px 0">';for(let i=0;i<N;i++){const t=i/(N-1),c=t<.5?mix(A,B,t*2):mix(B,C,(t-.5)*2);h+='<span style="flex:1;height:14px;border-radius:4px;background:'+(i<f?'rgb('+c.join(',')+')':'#E3EAF6')+'"></span>'}return h+'</div>'}
async function spdRender(){const el=SPD_EL;if(!el||!document.body.contains(el)){clearInterval(SPD_TM);SPD_TM=null;return}
 let S={},T={};try{S=await (await fetch('/api/speedtest')).json();T=await (await fetch('/api/traffic')).json()}catch(e){}
 const m=v=>v==null?'–':(v>=100?v.toFixed(0):v.toFixed(1)).replace('.',',')+' Mbit/s',R=(T.router&&T.router.ok&&T.router.rx&&T.router.rx.length)?T.router:(T.pc||{rx:[],tx:[]}),n=(R.rx||[]).length,run=S.state==='laeuft';
 const live=n?'<div class="mu" style="font-size:13px;margin-bottom:4px">Gerade jetzt ('+(R===T.pc?'dieser PC':'Internet am Router')+')</div><div style="display:flex;gap:18px;font-weight:700"><span style="color:#2f6bff">▼ '+m(R.rx[n-1]*8/1e6)+'</span><span style="color:#0d9488">▲ '+m(R.tx[n-1]*8/1e6)+'</span></div>':'';
 el.innerHTML=live+'<div style="height:10px"></div><div class="mu" style="font-size:13px">Messung zum Internet'+(run?' · läuft: '+esc(S.phase||''):S.zeit?' · zuletzt '+new Date(S.zeit*1000).toLocaleTimeString('de-DE',{hour:'2-digit',minute:'2-digit'}):'')+'</div>'
 +'<div style="display:flex;gap:16px;flex-wrap:wrap"><div style="flex:1;min-width:130px"><div class="mu" style="font-size:13px">▼ Download</div><div style="font-size:26px;font-weight:800;color:#2f6bff">'+m(S.down)+'</div>'+spdBar(S.down)+'</div><div style="flex:1;min-width:130px"><div class="mu" style="font-size:13px">▲ Upload</div><div style="font-size:26px;font-weight:800;color:#0d9488">'+m(S.up)+'</div>'+spdBar(S.up)+'</div></div>'
 +'<div class="mu" style="font-size:14px">Ping: <b>'+(S.ping!=null?S.ping+' ms':'–')+'</b></div>'+(S.state==='fehler'?'<div style="color:#e5384a;margin:6px 0">Messung fehlgeschlagen: '+esc(S.fehler||'')+'</div>':'')
 +'<button class="btn2" '+(run?'disabled':'')+' onclick="spdStart()" style="margin-top:10px;min-height:44px;width:100%">'+(run?'Messung läuft …':'Geschwindigkeit messen')+'</button><div class="mu" style="font-size:12px;margin-top:6px">Misst die Leitung des Servers (NAS) ins Internet, dauert ca. 20 Sek.</div>'}
async function spdStart(){try{await fetch('/api/speedtest',{method:'POST',body:'{}'})}catch(e){}spdRender()}
function spdMount(el){SPD_EL=el;spdRender();clearInterval(SPD_TM);SPD_TM=setInterval(spdRender,2000)}
function spdOpen(){let o=document.getElementById('spdov');if(!o){o=document.createElement('div');o.id='spdov';o.style.cssText='position:fixed;inset:0;z-index:50;background:#fff;overflow:auto;padding:16px';o.innerHTML='<div style="display:flex;justify-content:space-between;align-items:center;margin-bottom:10px"><h2 style="margin:0">Geschwindigkeit</h2><button class="b" id="spdx" style="width:auto;padding:8px 16px">Schließen</button></div><div id="spdbox"></div>';document.body.appendChild(o);document.getElementById('spdx').onclick=()=>{o.remove()}}spdMount(document.getElementById('spdbox'))}
async function upd(){if(!confirm('Server jetzt auf die neueste Version aktualisieren? Er startet dabei kurz neu (ca. 20 Sek.).'))return;try{const r=await fetch('/api/selfupdate',{method:'POST',body:'{}'}),j=await r.json();if(!r.ok)return alert(j.fehler||'Fehlgeschlagen');alert('Aktualisiert ('+j.dateien+' Dateien). Der Server startet neu – in etwa 20 Sekunden die Seite neu laden.')}catch(e){alert('Fehler: '+e)}}
function go(u){if(u==='js:bio'){if(window.IPMApp&&IPMApp.bio)IPMApp.bio();else alert('Die Fingerabdruck-Sperre gibt es nur in der Handy-App.');return}if(u==='js:spd'){$('#app').classList.remove('open');return spdOpen()}if(u==='js:upd')return upd();if(u==='js:app'){if(window.IPMApp&&IPMApp.settings)IPMApp.settings();else alert('Die Adresse (Zuhause / Unterwegs) stellst du in der Handy-App ein.');return}
 if(u==='/m'){$('#app').classList.remove('open');return}location.href=u}
$('#menu').onclick=e=>{const g=e.target.closest('[data-g]'),k=e.target.closest('[data-go]');
 if(k)return go(k.dataset.go);if(!g)return;const x=G.find(y=>y.id===g.dataset.g);if(x.go)return go(x.go);OPEN=OPEN===x.id?'':x.id;menu()};
$('#mbtn').onclick=()=>{$('#app').classList.add('open')};$('#x').onclick=$('#veil').onclick=()=>{$('#app').classList.remove('open')};
$('#list').onclick=e=>{const r=e.target.closest('[data-ip]');if(!r)return;const ip=r.dataset.ip,d=S&&S.devices.find(x=>x.ip===ip);
 if(d)d.blink=false;ack(ip);location.href='/?app=1&info='+encodeURIComponent(ip)};
$('#sf').textContent='NAS '+location.host;fetch('/api/version').then(r=>r.json()).then(j=>{$('#sf').textContent='NAS '+location.host+' · Server v'+(j.version||j.v||'?')}).catch(()=>{});menu();
async function loadState(){try{S=await get('/api/state');render()}catch(e){}}
async function loadNeu(){try{NL=(await get('/api/neu')).liste;renderInfo()}catch(e){}}
get('/api/settings').then(s=>{if(s.discover)DISC=s.discover;renderInfo()}).catch(()=>{});
loadState();loadNeu();setInterval(loadState,3000);setInterval(loadNeu,10000);
</script></body></html>
"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8", extra=None):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(b)

    def body(self):
        n = int(self.headers.get("Content-Length") or 0)
        try:
            return json.loads(self.rfile.read(min(n, 1 << 20)) or b"{}")
        except Exception:
            return {}

    def is_local(self):
        return self.client_address[0] in ("127.0.0.1", "::1")

    def auth(self):
        """True wenn kein Schutz aktiv oder der Zugangscode stimmt (Header, Cookie oder ?t=)."""
        if not TOKEN:
            return True
        ip = self.client_address[0]
        n, until = FAILS.get(ip, (0, 0))
        if until > time.time():
            return False
        t = self.headers.get("X-Token") or ""
        if not t:
            m = re.search(r"(?:^|;\s*)ipm_t=([^;]+)", self.headers.get("Cookie") or "")
            t = urllib.parse.unquote(m.group(1)) if m else ""
        if not t:
            t = parse_qs(urlparse(self.path).query).get("t", [""])[0]
        ok = hmac.compare_digest(t.encode("utf-8"), TOKEN.encode("utf-8"))
        if ok:
            FAILS.pop(ip, None)
        elif t:
            FAILS[ip] = (n + 1, time.time() + 60 if n + 1 >= 5 else 0)     # nach 5 Fehlversuchen 1 Minute Sperre
            time.sleep(0.4)
        return ok

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/api/version":
                return self.send(200, json.dumps({"v": VERSION, "geschuetzt": bool(TOKEN), "einrichtung": SETUP["offen"]}))
            if u.path == "/manifest.json":
                return self.send(200, MANIFEST, "application/manifest+json")
            if u.path == "/icon.png":
                return self.send(200, ICON_PNG, "image/png")
            if u.path == "/sw.js":
                return self.send(200, SW_JS, "text/javascript")
            if SETUP["offen"] and not TOKEN:
                if u.path in ("/", "/m", "/desktop"):
                    return self.send(200, login_page(True), "text/html; charset=utf-8")
                return self.send(401, json.dumps({"fehler": "Erst den Zugangscode festlegen"}))
            if not self.auth():
                if u.path in ("/", "/m", "/desktop"):
                    return self.send(200, login_page(False, "Falscher Zugangscode" if "ipm_t" in (self.headers.get("Cookie") or "") else ""),
                                     "text/html; charset=utf-8")
                return self.send(401, json.dumps({"fehler": "Nicht angemeldet"}))
            if u.path == "/m":
                return self.send(200, MOBILE_HTML, "text/html; charset=utf-8")
            if u.path == "/desktop":                         # Fensteransicht fuer den PC (Bento-Design, Farbschemas)
                extra = {}
                if q.get("t"):
                    extra["Set-Cookie"] = "ipm_t=" + urllib.parse.quote(q["t"][0]) + "; Path=/; Max-Age=31536000; SameSite=Strict"
                return self.send(200, DESKTOP_HTML, "text/html; charset=utf-8", extra)
            if u.path == "/wohnung":
                return self.send(200, WOHNUNG_HTML.replace("__VORLAGEN__", json.dumps(WOHN_VORLAGEN, ensure_ascii=False)), "text/html; charset=utf-8")
            if u.path == "/api/wohnung":
                try:
                    with open(os.path.join(DATA_DIR, "wohnung.json"), encoding="utf-8") as f:
                        return self.send(200, f.read())
                except Exception:
                    return self.send(200, "{}")
            if u.path in ("/", "/gross"):
                extra = {}
                if q.get("t"):
                    extra["Set-Cookie"] = "ipm_t=" + urllib.parse.quote(q["t"][0]) + "; Path=/; Max-Age=31536000; SameSite=Strict"
                # Startseite ohne Zusatz = die gewohnte Seite mit Menue und Schnellansicht; /gross = grosse Seite
                if u.path == "/" and not [k for k in q if k != "t"]:
                    return self.send(200, MOBILE_HTML, "text/html; charset=utf-8", extra)
                return self.send(200, HTML, "text/html; charset=utf-8", extra)
            if u.path == "/wecken":
                return self.send(200, WECKEN_HTML, "text/html; charset=utf-8")
            if u.path == "/pcsteuerung":
                return self.send(200, PCSTEUERUNG_HTML, "text/html; charset=utf-8")
            if u.path == "/api/pcs":
                return self.send(200, json.dumps({"pcs": pcs_liste()}))
            if u.path == "/api/pcs/suchen":
                return self.send(200, json.dumps({"gefunden": pcs_suchen()}))
            if u.path == "/api/wol":
                return self.send(200, json.dumps({"pcs": wol_list(), "gefunden": wol_gefunden()}))
            if u.path == "/api/neu":
                return self.send(200, json.dumps({"liste": neu_list()}))
            if u.path == "/api/settings":
                return self.send(200, json.dumps(settings()))
            if u.path == "/api/funk":
                return self.send(200, json.dumps(FUNK.view()))
            if u.path == "/api/config":                      # alles zum Abgleich PC <-> NAS
                with LOCK:
                    out = {"devices": [dict(d) for d in cfg["devices"]], "interval": cfg["interval"], "fails": cfg["fails"],
                           "discover": cfg.get("discover", 300), "router": cfg.get("router", ""), "prio": cfg.get("prio", {}),
                           "sound": cfg.get("sound", {}), "ntfy": cfg.get("ntfy", {})}
                return self.send(200, json.dumps(out))
            if u.path == "/api/range":
                dp = default_prefix()
                pre = q.get("prefix", [""])[0].strip() or dp
                return self.send(200, json.dumps(scan_range(pre, register=(pre == dp))))
            if u.path == "/api/chart":
                return self.send(200, json.dumps(chart_data(q.get("range", ["m"])[0], q.get("dev", ["all"])[0])))
            if u.path == "/api/log":
                lip = q.get("ip", [""])[0]
                rows = [r for r in log if r[1] == lip] if lip else log
                return self.send(200, json.dumps({"log": rows[::-1][:None if q.get("all") or lip else 3000]}))
            if u.path == "/api/bands":
                return self.send(200, json.dumps(bands(q.get("ip", [""])[0], q.get("rng", ["tag"])[0])))
            if u.path == "/api/speedtest":
                return self.send(200, json.dumps(SPEED))
            if u.path == "/api/traffic":
                return self.send(200, json.dumps(TRAFFIC))
            if u.path == "/api/export.json":
                dump = {"exportiert": fmt(time.time()), "geraete": snapshot()["devices"],
                        "protokoll": [dict(zip(["zeit", "ip", "name", "ereignis", "hinweis"], r)) for r in log],
                        "datenverkehr": TRAFFIC}
                return self.send(200, json.dumps(dump, ensure_ascii=False, indent=1), "application/json; charset=utf-8",
                                 {"Content-Disposition": "attachment; filename=ip-monitor-export.json"})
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
            if u.path == "/api/setup":                       # erster Start: Zugangscode festlegen (nur solange keiner gesetzt ist)
                code = str(b.get("code", ""))
                if TOKEN or not SETUP["offen"]:
                    return self.send(403, json.dumps({"fehler": "Bereits eingerichtet"}))
                if len(code) < 8:
                    return self.send(200, json.dumps({"fehler": "Mindestens 8 Zeichen"}))
                set_token(code)
                return self.send(200, "{}")
            if not self.auth():
                return self.send(401, json.dumps({"fehler": "Nicht angemeldet"}))
            if u.path == "/api/add":
                if b.get("items"):
                    for it in b["items"][:300]:
                        add_device(str(it.get("ip", "")), str(it.get("name", "")))
                else:
                    add_device(b.get("ip", ""), b.get("name", ""))
            elif u.path == "/api/remove":
                with LOCK:
                    rip = b.get("ip")
                    gone = next((d for d in cfg["devices"] if d["ip"] == rip), None)
                    cfg["devices"] = [d for d in cfg["devices"] if d["ip"] != rip]
                    state.pop(rip, None)
                    save_cfg()
                    if gone is not None:        # merken: taucht es wieder auf, ist es "schon mal vorhanden gewesen"
                        reg = next((x for x in REG["devs"].values() if x.get("ip") == rip), {})
                        mac = reg.get("mac", "")
                        info = {"ip": rip, "mac": mac, "name": gone.get("name") or reg.get("name", ""), "zeit": time.time()}
                        fr = REG.setdefault("frueher", {})
                        fr[rip] = info
                        if mac:
                            fr[mac] = info
                        save_reg()
            elif u.path == "/api/wol":
                wol_action(b)
            elif u.path == "/api/pcs":
                pcs_action(b)
            elif u.path == "/api/pcs/call":
                return self.send(200, json.dumps(pcs_call(str(b.get("id", "")), str(b.get("pfad", "")), b.get("body"))))
            elif u.path == "/api/wohnung":                   # Grundriss + Markierungen speichern
                if isinstance(b, dict) and isinstance(b.get("rooms"), list) and len(json.dumps(b)) < 200000:
                    with open(os.path.join(DATA_DIR, "wohnung.json"), "w", encoding="utf-8") as f:
                        json.dump({"rooms": b["rooms"][:60], "doors": (b.get("doors") or [])[:80], "marks": (b.get("marks") or [])[:120]}, f, ensure_ascii=False)
                else:
                    return self.send(400, json.dumps({"fehler": "ungueltig"}))
            elif u.path == "/api/speedtest":
                speedtest_start()
                return self.send(200, json.dumps(SPEED))
            elif u.path == "/api/selfupdate":                # Server-Dateien aus dem neuesten Release holen und neu starten
                if getattr(sys, "frozen", False):
                    return self.send(400, json.dumps({"fehler": "Nur auf dem NAS-Server moeglich"}))
                try:
                    n = selfupdate()
                except Exception as e:
                    return self.send(500, json.dumps({"fehler": "Update fehlgeschlagen: " + str(e)[:150]}))
                threading.Thread(target=restart_self, daemon=True).start()
                return self.send(200, json.dumps({"ok": True, "dateien": n}))
            elif u.path == "/api/ack":                       # Blinken beenden: Geraet wurde gesehen
                with LOCK:
                    for ip_, st_ in state.items():
                        if b.get("all") or ip_ == b.get("ip"):
                            st_["blink"] = False
            elif u.path == "/api/rename":
                with LOCK:
                    for d in cfg["devices"]:
                        if d["ip"] == b.get("ip"):
                            d["name"] = str(b.get("name", ""))[:60]
                    save_cfg()
            elif u.path == "/api/device":                    # Prioritaet, Toene, Meldung je Geraet
                with LOCK:
                    for d in cfg["devices"]:
                        if d["ip"] == b.get("ip") or b.get("alle") is True:
                            if b.get("ton") == "aus":            # nur Meldung bei EIN/AUS, kein Ton
                                d["ton_online"] = d["ton_offline"] = "kein"
                                d["meldung"] = "ja"
                            elif b.get("ton") == "an":           # Ton wieder wie in der Prioritaetsstufe
                                d["ton_online"] = d["ton_offline"] = "std"
                            if "name" in b and b.get("alle") is not True:
                                d["name"] = str(b["name"])[:60]
                            if b.get("prio") in DEFAULT_PRIO:
                                d["prio"] = b["prio"]
                            for k in ("ton_online", "ton_offline"):
                                if k in b:
                                    d[k] = str(b[k])[:300]
                            if b.get("meldung") in ("std", "ja", "nein"):
                                d["meldung"] = b["meldung"]
                    save_cfg()
            elif u.path == "/api/settings":
                with LOCK:
                    if "interval" in b:
                        cfg["interval"] = max(3, min(3600, int(b["interval"])))
                    if "fails" in b:
                        cfg["fails"] = max(1, min(10, int(b["fails"])))
                    if "auto_erfassen" in b:
                        cfg["auto_erfassen"] = bool(b["auto_erfassen"])
                    if "discover" in b:
                        cfg["discover"] = max(60, min(86400, int(b["discover"])))
                    if "router" in b:
                        r = str(b["router"]).strip()
                        cfg["router"] = str(ipaddress.ip_address(r)) if r else ""
                    if isinstance(b.get("prio"), dict):
                        cur = cfg.get("prio") if isinstance(cfg.get("prio"), dict) else {}
                        for k, v in b["prio"].items():
                            if k in DEFAULT_PRIO and isinstance(v, dict):
                                cur[k] = {**cur.get(k, {}), **{kk: vv for kk, vv in v.items()
                                                             if kk in ("online", "offline", "meldung", "wiederholen")}}
                        cfg["prio"] = cur
                    if isinstance(b.get("sound"), dict):
                        cfg["sound"] = {**(cfg.get("sound") or {}), **{k: b["sound"][k] for k in DEFAULT_SOUND if k in b["sound"]}}
                    if isinstance(b.get("ntfy"), dict):
                        cfg["ntfy"] = {"server": str(b["ntfy"].get("server", "https://ntfy.sh"))[:200],
                                       "topic": re.sub(r"[^A-Za-z0-9_-]", "", str(b["ntfy"].get("topic", "")))[:64]}
                    save_cfg()
                if len(str(b.get("zugangscode", ""))) >= 8:
                    set_token(str(b["zugangscode"]))
            elif u.path == "/api/funk/scan":                 # Funde eines Scanners (PC, Handy) einarbeiten
                f = [x for x in b.get("liste", []) if isinstance(x, dict)]
                ev = FUNK.ingest(str(b.get("quelle", "Scanner")), f, [t for t in b.get("arten", []) if t in ("wlan", "ble")],
                                 b.get("status") if isinstance(b.get("status"), dict) else {})
                return self.send(200, json.dumps({"neu": len(ev), "gesamt": len(FUNK.dev)}))
            elif u.path == "/api/funk/act":
                return self.send(200 if FUNK.act(b) else 400, json.dumps({"ok": True}))
            elif u.path == "/api/config":                    # Geraete und Einstellungen uebernehmen (Geraete werden ergaenzt/aktualisiert)
                n_new = 0
                with LOCK:
                    have = {d["ip"]: d for d in cfg["devices"]}
                    for d in b.get("devices", [])[:1024]:
                        ip = str(ipaddress.ip_address(str(d.get("ip", ""))))
                        keep = {k: d[k] for k in ("name", "prio", "ton_online", "ton_offline", "meldung") if k in d}
                        if ip in have:
                            have[ip].update(keep)
                        else:
                            cfg["devices"].append({"ip": ip, **keep})
                            n_new += 1
                    for k, lo, hi in (("interval", 3, 3600), ("fails", 1, 10), ("discover", 60, 86400)):
                        if k in b:
                            cfg[k] = max(lo, min(hi, int(b[k])))
                    if "router" in b:
                        cfg["router"] = str(b["router"])[:45]
                    for k in ("prio", "sound", "ntfy"):
                        if isinstance(b.get(k), dict):
                            cfg[k] = b[k]
                    save_cfg()
                return self.send(200, json.dumps({"neu": n_new, "gesamt": len(cfg["devices"])}))
            elif u.path == "/api/pushtest":
                threading.Thread(target=push_event, daemon=True, args=("IP Monitor", "Testmeldung – es funktioniert", "normal", "white_check_mark")).start()
            elif u.path == "/api/interval":
                with LOCK:
                    cfg["interval"] = max(3, min(3600, int(b.get("sec", 10))))
                    save_cfg()
            elif u.path == "/api/router":
                ip = str(ipaddress.ip_address(str(b.get("ip", "")).strip())) if str(b.get("ip", "")).strip() else ""
                with LOCK:
                    cfg["router"] = ip
                    save_cfg()
            elif u.path == "/api/clearlog":
                with LOCK:
                    log.clear()
                    open(LOGF, "w").close()
            elif u.path == "/api/neu/ack":
                neu_ack(None if b.get("all") else str(b.get("key", "")))
            elif u.path == "/api/discover":
                threading.Thread(target=scan_default, daemon=True).start()
            elif u.path == "/api/shutdown":
                if not self.is_local():
                    return self.send(403, json.dumps({"fehler": "Nur lokal erlaubt"}))
                self.send(200, "{}")
                threading.Thread(target=stop_all, daemon=True).start()
                return
            self.send(200, "{}")
        except ValueError:
            self.send(200, json.dumps({"fehler": "Ungültige Eingabe"}))
        except Exception as e:
            self.send(200, json.dumps({"fehler": str(e)}))


# ---------------------------------------------------------------- Zugangscode
TOKENF = os.path.join(DATA_DIR, "zugangscode.txt")
SETUP = {"offen": False}


def set_token(code):
    global TOKEN
    TOKEN = code
    SETUP["offen"] = False
    try:
        with open(TOKENF, "w", encoding="utf-8") as f:
            f.write(code)
        os.chmod(TOKENF, 0o600)
    except Exception:
        pass


def read_token():
    try:
        return open(TOKENF, encoding="utf-8").read().strip()
    except Exception:
        return ""


# ---------------------------------------------------------------- Start (Fenster-Programm lokal oder NAS ohne Fenster)
def make_server(host, port, cert=None, key=None):
    srv = ThreadingHTTPServer((host, port), H)
    srv.daemon_threads = True
    if cert and key:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(cert, key)
        srv.socket = ctx.wrap_socket(srv.socket, server_side=True)
    return srv


FUNK = None


def funk_init():
    global FUNK
    if FUNK is None:
        FUNK = funkmod.Funk(DATA_DIR)

        def melden(e):
            if FUNK.cfg.get("push", True):
                threading.Thread(target=push_event, daemon=True, args=(
                    "Funk-Umgebung", f"{e['name']} – {e['text']}", "hoch" if e["art"] != "NEU" else "normal",
                    "satellite")).start()
        FUNK.on_event = melden


def funk_loop():
    while not STOP.wait(10):
        try:
            FUNK.tick()
        except Exception:
            pass


def start_engine():
    funk_init()
    for fn in (monitor_loop, traffic_loop, discover_loop, fast_new_loop, funk_loop, pcs_loop):
        threading.Thread(target=fn, daemon=True).start()


def start_background(host="127.0.0.1", port=8766, token=""):
    """Fuer das Fenster-Programm: Ueberwachung + lokale Schnittstelle im Hintergrund starten."""
    global SERVER, HOST, PORT, TOKEN
    load()
    HOST, PORT, TOKEN = host, port, token
    SERVER = make_server(host, port)          # OSError, wenn der Port belegt ist
    start_engine()
    threading.Thread(target=SERVER.serve_forever, daemon=True).start()
    return SERVER


def main():
    """Server-Betrieb ohne Fenster (z. B. auf dem NAS)."""
    import argparse
    global SERVER, HOST, PORT, TOKEN
    ap = argparse.ArgumentParser(description="IP Monitor Server")
    ap.add_argument("--host", default=os.environ.get("IPM_HOST", "0.0.0.0"))
    ap.add_argument("--port", type=int, default=int(os.environ.get("IPM_PORT", "8766")))
    ap.add_argument("--cert", default=os.environ.get("IPM_CERT"))
    ap.add_argument("--key", default=os.environ.get("IPM_KEY"))
    ap.add_argument("--code", default=os.environ.get("IPM_CODE"), help="Zugangscode (sonst Einrichtung im Browser)")
    a = ap.parse_args()
    load()
    HOST, PORT = a.host, a.port
    TOKEN = a.code or read_token()
    SETUP["offen"] = not TOKEN
    SERVER = make_server(a.host, a.port, a.cert, a.key)
    start_engine()
    import signal

    def _term(*_):
        raise KeyboardInterrupt()
    try:
        signal.signal(signal.SIGTERM, _term)      # sauber beenden (Verlauf speichern), wenn das NAS die App ausschaltet
    except Exception:
        pass
    print(f"IP Monitor Server {VERSION} laeuft auf {a.host}:{a.port} "
          f"({'Einrichtung im Browser offen' if SETUP['offen'] else 'Zugangscode gesetzt'})", flush=True)
    try:
        SERVER.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        STOP.set()
        save_hist()


if __name__ == "__main__":
    main()
