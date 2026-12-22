"""Funk-Umgebung: WLAN-Netze und Bluetooth-Geraete in Reichweite erkennen (auch ohne Verbindung).

Laeuft nur auf dem PC mit WLAN-/Bluetooth-Adapter (nicht auf dem NAS). Es wird nur passiv gelauscht:
WLAN ueber die Windows-Netzwerkliste (netsh), Bluetooth ueber die Bibliothek "bleak".
Die Entfernung ist eine grobe Schaetzung aus der Signalstaerke (Waende und Antennen verfaelschen sie stark).
"""
import asyncio
import json
import os
import re
import shutil
import subprocess
import threading
import time

IS_WIN = os.name == "nt"
STATUS_OK = "ok"

# Bluetooth-Herstellerkennungen (Company IDs), nur die haeufigsten
BLE_HERSTELLER = {0x004C: "Apple", 0x0006: "Microsoft", 0x0075: "Samsung", 0x00E0: "Google", 0x0087: "Garmin",
                  0x00D2: "Dialog Semiconductor", 0x0059: "Nordic Semiconductor", 0x0157: "Huami (Amazfit/Xiaomi)",
                  0x038F: "Xiaomi", 0x02E5: "Espressif (ESP32)", 0x0499: "Ruuvi", 0x0171: "Amazon", 0x000F: "Broadcom",
                  0x001D: "Qualcomm", 0x0002: "Intel", 0x000A: "Qualcomm (CSR)", 0x0131: "Cypress", 0x0310: "Bose",
                  0x009E: "Bose", 0x0001: "Nokia", 0x0003: "IBM", 0x0030: "ST Microelectronics", 0x0A12: "CSR"}


def schaetze_entfernung(rssi, typ):
    """Grobe Entfernung in Metern aus der Signalstaerke (Pegel-Modell, Innenraum)."""
    if rssi is None:
        return None
    ref = -40 if typ == "wlan" else -59          # erwartete Staerke in 1 m
    d = 10 ** ((ref - rssi) / (10 * 2.7))
    return max(0.3, min(d, 99))


def entfernung_text(rssi, typ):
    d = schaetze_entfernung(rssi, typ)
    if d is None:
        return "außer Reichweite"
    if d < 1:
        return "< 1 m"
    return f"ca. {d:.0f} m" if d >= 3 else f"ca. {d:.1f} m"


def staerke_prozent(rssi):
    if rssi is None:
        return 0
    return int(max(0, min(100, (rssi + 100) * 100 / 60)))     # -100 dBm = 0 %, -40 dBm = 100 %



# ------------------------------------------------------------------ Kategorien
KATEGORIEN = ["FRITZ!Box", "Router/WLAN-Netz", "Handy", "Kopfhörer/Audio", "Smartwatch/Fitness", "TV/Streaming", "Drucker", "Kamera",
              "Smart Home", "Computer/Laptop", "Tracker", "Auto", "Sonstige"]
_KAT_REGELN = [
    ("Tracker", ["airtag", "smarttag", "tile", "chipolo", "tracker"]),
    ("FRITZ!Box", ["fritz"]),
    ("Kopfhörer/Audio", ["airpods", "buds", "headphone", "kopfh", "earbuds", "headset", "wh-1000", "wf-1000", "jbl", "bose", "beats", "sonos",
                         "soundbar", "speaker", "lautsprecher", "echo", "marshall", "boombox", "soundcore", "anker"]),
    ("Smartwatch/Fitness", ["watch", "amazfit", "garmin", "fenix", "forerunner", "band", "fitbit", "whoop", "huami", "polar", "suunto", "mi band"]),
    ("Handy", ["iphone", "galaxy", "pixel", "redmi", "poco", "oneplus", "huawei", "xiaomi", "handy", "phone", "oppo", "realme", "motorola", "nothing"]),
    ("TV/Streaming", ["bravia", "webos", "firetv", "fire tv", "chromecast", "roku", "apple tv", "appletv", "smarttv", "smart tv", "tv", "shield"]),
    ("Drucker", ["printer", "drucker", "laserjet", "officejet", "deskjet", "epson", "brother", "canon", "envy"]),
    ("Kamera", ["cam", "camera", "eufycam", "ipcam", "webcam", "kamera", "eufy", "reolink", "wyze", "arlo", "ring", "doorbell", "klingel"]),
    ("Smart Home", ["tuya", "shelly", "esp", "plug", "steckdose", "hue", "zigbee", "lamp", "licht", "sensor", "thermo", "tado", "homematic",
                    "ruuvi", "smart", "bulb", "wiz", "yeelight", "govee", "switchbot", "lock"]),
    ("Computer/Laptop", ["laptop", "desktop", "macbook", "thinkpad", "notebook", "surface", "-pc", "pc-", "imac", "mac mini", "dell", "lenovo", "asus"]),
    ("Auto", ["bmw", "audi", "tesla", "mercedes", "volkswagen", "carplay", "car ", "mazda", "skoda", "opel", "ford"]),
]


def kategorie_raten(typ, name, vendor=""):
    t = f"{name} {vendor}".lower()
    tokens = set(re.findall(r"[a-z0-9]+", t))
    for kat, kws in _KAT_REGELN:
        for kw in kws:
            if (len(kw) >= 5 and kw in t) or (len(kw) < 5 and (kw in tokens or (not kw.isalnum() and kw in t))):
                return kat
    return "Router/WLAN-Netz" if typ == "wlan" else "Sonstige"


# ------------------------------------------------------------------ WLAN
def parse_netsh(text):
    """Ausgabe von 'netsh wlan show networks mode=bssid' lesen (deutsch und englisch)."""
    out, ssid, cur, sec = [], "", None, ""
    for raw in text.splitlines():
        line = raw.strip()
        m = re.match(r"^SSID\s+\d+\s*:\s*(.*)$", line)
        if m:
            ssid = m.group(1).strip()
            cur = None
            continue
        m = re.match(r"^BSSID\s+\d+\s*:\s*([0-9a-fA-F:\-]{17})", line)
        if m:
            cur = {"typ": "wlan", "name": ssid or "(verstecktes Netz)", "mac": m.group(1).lower().replace("-", ":"),
                   "rssi": None, "kanal": "", "sicher": sec}
            out.append(cur)
            continue
        if cur is None:
            m = re.match(r"^(Authentifizierung|Authentication)\s*:\s*(.*)$", line)
            if m:
                sec = m.group(2).strip()
            continue
        m = re.match(r"^[^:]+:\s*(\d{1,3})\s*%$", line)
        if m and cur["rssi"] is None:
            cur["rssi"] = int(m.group(1)) // 2 - 100            # Windows liefert Prozent: dBm ~ Prozent/2 - 100
            continue
        m = re.match(r"^(Kanal|Channel)\s*:\s*(\d+)", line)
        if m:
            cur["kanal"] = m.group(2)
    return out



def parse_nmcli(text):
    out = []
    for line in text.splitlines():
        parts = re.split(r"(?<!\\):", line)
        if len(parts) < 5:
            continue
        ssid, bssid, sig, chan, secu = [p.replace("\\:", ":") for p in parts[:5]]
        try:
            pct = int(sig)
        except ValueError:
            continue
        out.append({"typ": "wlan", "name": ssid or "(verstecktes Netz)", "mac": bssid.lower(), "rssi": pct // 2 - 100,
                    "kanal": chan, "sicher": secu or "offen"})
    return out


def scan_wlan():
    """-> (liste, status). status ist STATUS_OK oder ein Hinweistext."""
    try:
        if IS_WIN:
            r = subprocess.run(["netsh", "wlan", "show", "networks", "mode=bssid"], capture_output=True, timeout=20,
                               creationflags=0x08000000)
            txt = r.stdout.decode("cp850", "replace") if r.stdout else ""
            res = parse_netsh(txt)
            if not res:
                return [], "Kein WLAN-Adapter gefunden oder WLAN ist ausgeschaltet."
            return res, STATUS_OK
        if shutil.which("nmcli"):
            r = subprocess.run(["nmcli", "-t", "-f", "SSID,BSSID,SIGNAL,CHAN,SECURITY", "dev", "wifi", "list", "--rescan", "yes"],
                               capture_output=True, text=True, timeout=25)
            res = parse_nmcli(r.stdout)
            return (res, STATUS_OK) if res else ([], "Kein WLAN-Adapter gefunden oder WLAN ist ausgeschaltet.")
        return [], "WLAN-Suche ist auf diesem System nicht verfügbar."
    except Exception as e:
        return [], f"WLAN-Suche fehlgeschlagen: {e}"


# ------------------------------------------------------------------ Bluetooth
def scan_ble(dauer=5.0):
    """-> (liste, status)."""
    try:
        from bleak import BleakScanner
    except Exception:
        return [], "Bluetooth-Modul (bleak) fehlt oder wird auf diesem System nicht unterstützt."

    async def run():
        return await BleakScanner.discover(timeout=dauer, return_adv=True)
    try:
        res = asyncio.run(run())
    except Exception as e:
        msg = str(e).strip() or e.__class__.__name__
        return [], f"Bluetooth nicht verfügbar: {msg[:90]}"
    out = []
    for addr, (dev, adv) in res.items():
        her = ""
        for cid in (adv.manufacturer_data or {}):
            her = BLE_HERSTELLER.get(cid, "")
            if her:
                break
        name = (adv.local_name or getattr(dev, "name", None) or "").strip()
        out.append({"typ": "ble", "name": name or "(ohne Namen)", "mac": str(addr).lower(), "rssi": adv.rssi,
                    "hersteller": her, "kanal": "", "sicher": ""})
    return out, STATUS_OK


def lokal_scannen(wlan=True, ble=True):
    """Funk-Umgebung dieses Geraets abfragen -> (liste, arten, status). Fuer Scanner (PC, Handy)."""
    found, arten, status = [], [], {}
    if wlan:
        res, st = scan_wlan()
        status["wlan"] = st
        if st == STATUS_OK:
            found += res
            arten.append("wlan")
    if ble:
        res, st = scan_ble()
        status["ble"] = st
        if st == STATUS_OK:
            found += res
            arten.append("ble")
    return found, arten, status


# ------------------------------------------------------------------ Verwaltung und Ueberwachung (laeuft auf dem Server/NAS)
class Funk:
    """Sammelt die Funddaten aller Scanner (PC, Handy ...), erkennt neue Geraete und ueberwacht ausgewaehlte."""

    def __init__(self, data_dir):
        self.path = os.path.join(data_dir, "funk.json")
        self.lock = threading.RLock()
        self.cfg = {"auto": True, "intervall": 30, "wlan": True, "ble": True, "ton": "", "weg_nach": 3, "push": True}
        self.dev, self.events, self.next_id = {}, [], 1
        self.baseline = {"wlan": False, "ble": False}
        self.quellen = {}                       # Scanner -> letzte Meldung
        self.on_event = None
        self.load()

    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                j = json.load(f)
            self.cfg.update(j.get("cfg", {}))
            self.dev = j.get("dev", {})
            self.events = j.get("events", [])[-300:]
            self.next_id = j.get("next_id", len(self.events) + 1)
            self.baseline.update(j.get("baseline", {}))
            for d in self.dev.values():
                d["in_range"], d["rssi"] = False, None
                if d.get("lrssi") is None:
                    d["lrssi"] = d.get("best")          # aeltere Daten: beste Staerke als Ersatz fuer die letzte
        except Exception:
            pass

    def save(self):
        with self.lock:
            data = {"cfg": self.cfg, "dev": self.dev, "events": self.events[-300:], "baseline": self.baseline, "next_id": self.next_id}
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except Exception:
            pass

    def timeout(self):
        return max(60, int(self.cfg["weg_nach"]) * int(self.cfg["intervall"]))

    @staticmethod
    def _benannt(d):
        nm = (d.get("usernm") or d.get("name") or "").strip()
        return bool(d.get("watch") or (nm and not nm.startswith("(") and nm.lower() not in ("unknown", "n/a")))

    def event(self, art, d, text, now):
        e = {"id": self.next_id, "zeit": time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(now)), "art": art, "typ": d["typ"],
             "name": d.get("usernm") or d["name"], "mac": d["mac"], "text": text}
        self.next_id += 1
        self.events.append(e)
        return e

    def ingest(self, quelle, found, arten, status=None, now=None):
        """Funde eines Scanners einarbeiten. arten = Arten, die der Scanner abgefragt hat. Gibt neue Ereignisse zurueck."""
        now = now or time.time()
        ev = []
        with self.lock:
            q = self.quellen.setdefault(str(quelle)[:40], {})
            q.update({"zeit": now, "arten": list(arten), "status": status or {}})
            for f in found[:2000]:
                if f.get("typ") not in ("wlan", "ble") or not f.get("mac"):
                    continue
                key = f["typ"][0] + ":" + str(f["mac"]).lower()
                d = self.dev.get(key)
                erst = d is None
                if erst:
                    d = {"typ": f["typ"], "mac": str(f["mac"]).lower(), "name": str(f.get("name", ""))[:80], "first": now,
                         "neu": bool(self.baseline[f["typ"]]), "watch": False, "best": f.get("rssi"), "lrssi": f.get("rssi"), "vendor": "",
                         "in_range": False, "usernm": "", "last": now}
                    self.dev[key] = d
                    if d["typ"] == "ble" and not self._benannt(d):
                        d["neu"] = False                      # anonym: wechselnde Adresse, kein Name -> nicht als "neu" melden
                    elif d["typ"] == "ble" and d["name"] and any(o["typ"] == "ble" and o["name"] == d["name"] for o in self.dev.values() if o is not d):
                        d["neu"] = False                      # gleicher Name wie ein bekanntes Geraet: vermutlich nur neue Zufalls-Adresse
                    if d["neu"]:
                        ev.append(self.event("NEU", d, "neu in Reichweite", now))
                nm = str(f.get("name", ""))[:80]
                if nm and not nm.startswith("("):
                    d["name"] = nm
                elif not d.get("name"):
                    d["name"] = nm
                if f.get("hersteller") and not d["vendor"]:
                    d["vendor"] = str(f["hersteller"])[:40]
                d["kanal"], d["sicher"] = str(f.get("kanal", ""))[:8], str(f.get("sicher", ""))[:30]
                r = f.get("rssi")
                if isinstance(r, (int, float)):
                    if d["best"] is None or r > d["best"]:
                        d["best"] = r
                    d["rssi"] = r
                    d["lrssi"] = r                      # bleibt auch nach "ausser Reichweite" erhalten: letzte bekannte Signalstaerke
                    d["lzeit"] = now
                d["last"], d["quelle"] = now, str(quelle)[:40]
                if not d["in_range"]:
                    d["in_range"] = True
                    if d["watch"] and not erst:
                        ev.append(self.event("DA", d, "in Reichweite", now))
            for t in arten:                       # erster Durchlauf je Art = Basis (alles bekannt)
                if t in self.baseline:
                    self.baseline[t] = True
            ev += self.tick(now, _locked=True)
        self.save()
        self.melden(ev)
        return ev

    def tick(self, now=None, _locked=False):
        """Geraete, die zu lange nicht gesehen wurden, auf 'ausser Reichweite' setzen."""
        now = now or time.time()
        ev = []
        with self.lock:
            tmo = self.timeout()
            for d in self.dev.values():
                if d["in_range"] and now - d.get("last", 0) > tmo:
                    d["in_range"], d["rssi"] = False, None
                    if d["watch"]:
                        ev.append(self.event("WEG", d, "außer Reichweite", now))
        if not _locked:
            if ev:
                self.save()
            self.melden(ev)
        return ev

    def melden(self, ev):
        for e in ev:
            if self.on_event:
                try:
                    self.on_event(e)
                except Exception:
                    pass

    def items(self, art=None):
        with self.lock:
            out = []
            for key, d in self.dev.items():
                if d.get("ignor") and not d["watch"]:
                    continue
                if art == "watch" and not d["watch"]:
                    continue
                if art in ("wlan", "ble") and d["typ"] != art:
                    continue
                if art == "neu" and (not d["neu"] or (d["typ"] == "ble" and not self._benannt(d))):
                    continue
                x = dict(d)
                x["key"] = key
                x["anonym"] = d["typ"] == "ble" and not self._benannt(d)
                if x["anonym"]:
                    x["neu"] = False
                nm = d["name"]
                if not d.get("usernm") and (not nm.strip() or nm.strip().lower() in ("(ohne namen)", "(versteckt)", "(hidden)")):
                    # ohne eigenen Namen: Hersteller/Art und Ende der MAC zeigen, damit man das Geraet erkennt
                    v = d.get("vendor") or ""
                    base = (v + "-Gerät") if v else ("Verstecktes WLAN" if d["typ"] == "wlan" else "Unbekanntes Bluetooth-Gerät")
                    nm = base + " …" + str(d.get("mac", key))[-5:]
                x["anzeige"] = d.get("usernm") or nm
                x["kat"] = d.get("kat_user") or kategorie_raten(d["typ"], d["name"], d.get("vendor", ""))
                x["kat_auto"] = not d.get("kat_user")
                out.append(x)
        out.sort(key=lambda x: (not x["in_range"], -(x["rssi"] if x["rssi"] is not None else -999), x["anzeige"].lower()))
        return out

    def view(self):
        with self.lock:
            namen = {x["key"]: x for x in self.items()}
            evs = []
            for e in self.events[-80:]:
                x = namen.get(e["typ"][0] + ":" + str(e["mac"]).lower())
                if x is None or x.get("anonym"):
                    continue
                evs.append(dict(e, name=x["anzeige"]))
            return {"cfg": dict(self.cfg), "kategorien": KATEGORIEN, "dev": self.items(), "events": evs[-40:],
                    "quellen": {k: dict(v) for k, v in self.quellen.items()}, "zeit": time.time()}

    def act(self, b):
        """Bedienung von einem Client: watch, ack, rename, vergessen, cfg."""
        a, key = b.get("aktion"), b.get("key")
        with self.lock:
            d = self.dev.get(key) if key else None
            if a == "watch" and d:
                d["watch"] = bool(b.get("wert"))
                if d["watch"]:
                    d.pop("ignor", None)
                if d["watch"] and not d.get("usernm") and d.get("name") and not d["name"].startswith("("):
                    d["usernm"] = d["name"]                 # Name dauerhaft behalten, auch wenn das Gerät ihn später nicht mehr sendet
            elif a == "ack":
                for k, x in self.dev.items():
                    if not key or k == key:
                        x["neu"] = False
            elif a == "verwerfen" and d:                 # Geraet ausblenden (nicht neu, nicht ueberwacht), bleibt weg
                d["ignor"], d["neu"], d["watch"] = True, False, False
            elif a == "rename" and d:
                d["usernm"] = str(b.get("wert", "")).strip()[:80]
            elif a == "kategorie" and d:
                w = str(b.get("wert", ""))
                if w in KATEGORIEN:
                    d["kat_user"] = w
                else:
                    d.pop("kat_user", None)                # leer = wieder automatisch
            elif a == "leeren":                      # alles Gefundene verwerfen, neue Basis beim naechsten Scan
                self.dev = {k: v for k, v in self.dev.items() if v.get("watch")}     # Ueberwachte bleiben in der Liste
                self.events, self.quellen = [], {}
                self.baseline = {"wlan": False, "ble": False}
            elif a == "vergessen" and key:
                self.dev.pop(key, None)
            elif a == "cfg" and isinstance(b.get("wert"), dict):
                w = b["wert"]
                if "auto" in w:
                    self.cfg["auto"] = bool(w["auto"])
                if "intervall" in w:
                    self.cfg["intervall"] = max(10, min(3600, int(w["intervall"])))
                for k in ("wlan", "ble", "push"):
                    if k in w:
                        self.cfg[k] = bool(w[k])
                if "ton" in w:
                    self.cfg["ton"] = str(w["ton"])[:40]
            else:
                return False
        self.save()
        return True
