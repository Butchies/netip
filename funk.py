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


# ------------------------------------------------------------------ Verwaltung und Ueberwachung
class Funk:
    def __init__(self, data_dir, wlan_fn=scan_wlan, ble_fn=scan_ble):
        self.path = os.path.join(data_dir, "funk.json")
        self.wlan_fn, self.ble_fn = wlan_fn, ble_fn
        self.lock = threading.RLock()
        self.cfg = {"auto": False, "intervall": 30, "wlan": True, "ble": True, "ton": "", "weg_nach": 3}
        self.dev, self.events = {}, []
        self.status = {"wlan": "", "ble": ""}
        self.baseline = {"wlan": False, "ble": False}
        self.last_scan, self.scanning = 0.0, False
        self.stop = threading.Event()
        self.thread = None
        self.on_event = None
        self.load()

    # -- Speicher
    def load(self):
        try:
            with open(self.path, "r", encoding="utf-8") as f:
                j = json.load(f)
            self.cfg.update(j.get("cfg", {}))
            self.dev = j.get("dev", {})
            self.events = j.get("events", [])[-300:]
            self.baseline.update(j.get("baseline", {}))
            for d in self.dev.values():
                d["in_range"], d["rssi"], d["missed"] = False, None, 0
        except Exception:
            pass

    def save(self):
        with self.lock:
            data = {"cfg": self.cfg, "dev": self.dev, "events": self.events[-300:], "baseline": self.baseline}
        tmp = self.path + ".tmp"
        try:
            with open(tmp, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False)
            os.replace(tmp, self.path)
        except Exception:
            pass

    # -- Scan
    def scan_once(self):
        """Einen Durchlauf machen. Gibt die neuen Ereignisse zurueck."""
        if self.scanning:
            return []
        self.scanning = True
        try:
            found, ran = [], []
            if self.cfg["wlan"]:
                res, st = self.wlan_fn()
                self.status["wlan"] = st
                if st == STATUS_OK:
                    found += res
                    ran.append("wlan")
            else:
                self.status["wlan"] = "ausgeschaltet"
            if self.cfg["ble"]:
                res, st = self.ble_fn()
                self.status["ble"] = st
                if st == STATUS_OK:
                    found += res
                    ran.append("ble")
            else:
                self.status["ble"] = "ausgeschaltet"
            ev = self.merge(found, ran)
            self.last_scan = time.time()
            self.save()
            for e in ev:
                if self.on_event:
                    try:
                        self.on_event(e)
                    except Exception:
                        pass
            return ev
        finally:
            self.scanning = False

    def merge(self, found, ran):
        now = time.time()
        ev = []
        with self.lock:
            seen = set()
            for f in found:
                key = f["typ"][0] + ":" + f["mac"]
                seen.add(key)
                d = self.dev.get(key)
                erst = d is None
                if erst:
                    d = {"typ": f["typ"], "mac": f["mac"], "name": f["name"], "first": now, "neu": bool(self.baseline[f["typ"]]),
                         "watch": False, "best": f["rssi"], "vendor": "", "in_range": False, "missed": 0, "usernm": ""}
                    self.dev[key] = d
                    if d["neu"]:
                        ev.append(self.event("NEU", d, "neu in Reichweite"))
                if f["name"] and not f["name"].startswith("("):
                    d["name"] = f["name"]
                elif not d.get("name"):
                    d["name"] = f["name"]
                if f.get("hersteller") and not d["vendor"]:
                    d["vendor"] = f["hersteller"]
                d["kanal"], d["sicher"] = f.get("kanal", ""), f.get("sicher", "")
                if f["rssi"] is not None and (d["best"] is None or f["rssi"] > d["best"]):
                    d["best"] = f["rssi"]
                d["rssi"], d["last"], d["missed"] = f["rssi"], now, 0
                if not d["in_range"]:
                    d["in_range"] = True
                    if d["watch"] and not erst:
                        ev.append(self.event("DA", d, "in Reichweite"))
            for key, d in self.dev.items():
                if key in seen or d["typ"] not in ran:
                    continue
                d["missed"] = d.get("missed", 0) + 1
                if d["in_range"] and d["missed"] >= self.cfg["weg_nach"]:
                    d["in_range"], d["rssi"] = False, None
                    if d["watch"]:
                        ev.append(self.event("WEG", d, "außer Reichweite"))
            for t in ran:                          # erster Durchlauf je Art = Basis (alles bekannt)
                self.baseline[t] = True
        return ev

    def event(self, art, d, text):
        e = {"zeit": time.strftime("%Y-%m-%d %H:%M:%S"), "art": art, "typ": d["typ"], "name": d.get("usernm") or d["name"],
             "mac": d["mac"], "text": text}
        self.events.append(e)
        return e

    # -- Automatik
    def start(self):
        if self.thread and self.thread.is_alive():
            return
        self.stop.clear()
        self.thread = threading.Thread(target=self.loop, daemon=True)
        self.thread.start()

    def loop(self):
        while not self.stop.is_set():
            if self.cfg["auto"]:
                try:
                    self.scan_once()
                except Exception:
                    pass
                self.stop.wait(max(10, int(self.cfg["intervall"])))
            else:
                self.stop.wait(2)

    def shutdown(self):
        self.stop.set()
        self.save()

    # -- Bedienung
    def set_cfg(self, **kw):
        with self.lock:
            self.cfg.update({k: v for k, v in kw.items() if k in self.cfg})
        self.save()

    def items(self, art=None):
        with self.lock:
            out = []
            for key, d in self.dev.items():
                if art == "watch" and not d["watch"]:
                    continue
                if art in ("wlan", "ble") and d["typ"] != art:
                    continue
                if art == "neu" and not d["neu"]:
                    continue
                x = dict(d)
                x["key"] = key
                x["anzeige"] = d.get("usernm") or d["name"]
                out.append(x)
        out.sort(key=lambda x: (not x["in_range"], -(x["rssi"] if x["rssi"] is not None else -999), x["anzeige"].lower()))
        return out

    def watch(self, key, on):
        with self.lock:
            if key in self.dev:
                self.dev[key]["watch"] = bool(on)
        self.save()

    def ack(self, key=None):
        with self.lock:
            for k, d in self.dev.items():
                if key is None or k == key:
                    d["neu"] = False
        self.save()

    def rename(self, key, name):
        with self.lock:
            if key in self.dev:
                self.dev[key]["usernm"] = name.strip()
        self.save()

    def vergessen(self, key):
        with self.lock:
            self.dev.pop(key, None)
        self.save()
