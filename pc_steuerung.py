# -*- coding: utf-8 -*-
"""PC Steuerung – zweites Programm neben IP Monitor.
Laeuft unsichtbar im Hintergrund (am besten als Administrator) und bietet im Heimnetz eine kleine,
mit Zugangscode geschuetzte Schnittstelle: Monitoring (Temperaturen, Auslastung, Luefter, Datentraeger),
Luefterkurven, Fernbefehle (Herunterfahren, Neustart, Ruhezustand, Sperren, Bildschirm aus, Lautstaerke,
Programme starten/beenden) und Warnungen. Bedient wird sie ueber IP Monitor (Seite "PC Steuerung")."""
import atexit
import hmac
import ipaddress
import json
import os
import platform
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import psutil

VERSION = "2.0"
PORT = 8770          # nicht 8767: den nutzt IP Monitor selbst (Einzel-Instanz-Pruefung)
NT = os.name == "nt"
DATA = os.path.join(os.environ.get("ProgramData", os.path.expanduser("~")), "PC-Steuerung") if NT \
    else os.path.join(os.path.expanduser("~"), ".pc-steuerung")
CFG_PATH = os.path.join(DATA, "config.json")
LOCK = threading.RLock()
LOGF = os.path.join(DATA, "log.txt")


def plog(t):
    """Kleines Protokoll (C:\\ProgramData\\PC-Steuerung\\log.txt), damit Fehler nachvollziehbar sind."""
    try:
        os.makedirs(DATA, exist_ok=True)
        if os.path.exists(LOGF) and os.path.getsize(LOGF) > 300000:
            os.replace(LOGF, LOGF + ".alt")
        with open(LOGF, "a", encoding="utf-8") as f:
            f.write(time.strftime("%d.%m.%Y %H:%M:%S  ") + str(t) + "\n")
    except Exception:
        pass

STOP = threading.Event()

DEFAULT = {
    "token": "",
    "port": PORT,
    "name": "",
    "auto_koppeln": True,     # Kopplung aus dem Heimnetz ohne Rueckfrage am PC (in der Datei auf false stellen = mit Rueckfrage)
    "programme": [],          # [{"name": "...", "pfad": "C:\\...\\x.exe", "args": ""}]  nur lokal in der Datei pflegen
    "schwellen": {"cpu_temp": 85, "gpu_temp": 85, "platte_frei_prozent": 8, "ram_prozent": 95, "notfall_temp": 92},
    "luefter": {},            # steuer-id -> {"modus": "auto|fest|kurve", "fest": 50, "quelle": "cpu|gpu|max", "kurve": [[40,30],[60,50],[80,100]]}
}
cfg = {}
STATUS = {}
HIST = []                      # Verlauf, alle 10 s ein Punkt, 6 Stunden
WARN = {}                      # key -> {"text","seit"}
LHM = {"ok": False, "fehler": "", "computer": None, "controls": {}}


# ---------------------------------------------------------------- Einstellungen
def load_cfg():
    global cfg
    try:
        os.makedirs(DATA, exist_ok=True)
    except OSError:
        pass
    c = {}
    try:
        with open(CFG_PATH, encoding="utf-8") as f:
            c = json.load(f)
    except Exception:
        pass
    out = json.loads(json.dumps(DEFAULT))
    for k, v in c.items():
        if isinstance(out.get(k), dict) and isinstance(v, dict):
            out[k].update(v)
        else:
            out[k] = v
    if int(out.get("port", PORT)) == 8767:
        out["port"] = PORT          # alte Einstellung: 8767 kollidiert mit IP Monitor
    if not out["token"]:
        out["token"] = secrets.token_urlsafe(9)
    if not out["name"]:
        out["name"] = socket.gethostname()
    cfg = out
    try:
        save_cfg()
    except OSError:
        pass          # z. B. normales Benutzerkonto ohne Schreibrecht: Datei wird nur gelesen


def save_cfg():
    with LOCK:
        tmp = CFG_PATH + ".tmp"
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(cfg, f, ensure_ascii=False, indent=1)
        os.replace(tmp, CFG_PATH)


# ---------------------------------------------------------------- Sensoren (LibreHardwareMonitor, optional)
def lhm_start():
    """Temperaturen/Luefter/Spannungen ueber die LibreHardwareMonitor-Bibliothek (nur Windows, braucht Administrator)."""
    if not NT:
        LHM["fehler"] = "nur unter Windows"
        return
    flag = os.path.join(DATA, "lhm_start.flag")
    stufe = int(cfg.get("lhm_stufe", 0))
    if os.path.exists(flag):          # beim letzten Start ist das Programm beim Laden der Sensoren abgestuerzt: abgespeckt weiter
        stufe += 1
        cfg["lhm_stufe"] = stufe
        try:
            save_cfg()
            os.remove(flag)
        except OSError:
            pass
        plog("Absturz beim Laden der Sensoren erkannt, naechste Stufe: %d" % stufe)
    if stufe >= 2:
        LHM["fehler"] = "Der Sensor-Treiber hat das Programm zweimal beendet und ist abgeschaltet. Zum erneuten Versuch in C:\\ProgramData\\PC-Steuerung\\config.json den Eintrag lhm_stufe auf 0 setzen."
        plog("Sensoren abgeschaltet")
        return
    try:
        with open(flag, "w") as f:
            f.write(str(time.time()))
    except OSError:
        pass
    plog("Sensor-Bibliothek wird geladen")
    try:
        base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
        d = os.path.join(base, "lhm")
        import pythonnet
        try:
            pythonnet.load("netfx")
        except Exception:
            pass
        import clr  # noqa
        sys.path.append(d)
        os.environ["PATH"] = d + os.pathsep + os.environ.get("PATH", "")
        clr.AddReference(os.path.join(d, "LibreHardwareMonitorLib.dll"))
        from LibreHardwareMonitor.Hardware import Computer
        c = Computer()
        for a in (("IsCpuEnabled", "IsGpuEnabled", "IsMotherboardEnabled") if stufe >= 1 else
                  ("IsCpuEnabled", "IsGpuEnabled", "IsMotherboardEnabled", "IsControllerEnabled", "IsStorageEnabled", "IsMemoryEnabled")):
            try:
                setattr(c, a, True)
            except Exception:
                pass
        c.Open()
        LHM["computer"] = c
        LHM["ok"] = True
        atexit.register(luefter_alle_auto)
        plog("Sensoren bereit")
    except Exception as e:
        LHM["fehler"] = ("%s: %s" % (type(e).__name__, e))[:300]
        plog("Sensoren Fehler: " + LHM["fehler"])
    try:
        os.remove(flag)
    except OSError:
        pass


def _walk(hw):
    yield hw
    for s in hw.SubHardware:
        yield from _walk(s)


MARK = os.path.join(DATA, "lhm_aktuell.txt")
RUNDEN = [0]


def crash_pruefen():
    """Beim Start: blieb vom letzten Mal eine Markierung stehen, ist genau dieses Bauteil abgestuerzt -> kuenftig ueberspringen."""
    try:
        with open(MARK, encoding="utf-8") as f:
            name = f.read().strip()
        os.remove(MARK)
    except OSError:
        return
    if name:
        cfg.setdefault("lhm_skip", [])
        if name not in cfg["lhm_skip"]:
            cfg["lhm_skip"].append(name)
            save_cfg()
        plog("Bauteil hat das Programm beendet und wird uebersprungen: " + name)


def lhm_lesen():
    """-> dict mit temps, luefter, steuerungen (jeweils Listen)"""
    out = {"temps": [], "luefter": [], "steuer": [], "last": [], "takt": [], "strom": []}
    c = LHM["computer"]
    if not (LHM["ok"] and c):
        return out
    ctl = {}
    for top in c.Hardware:
        for hw in _walk(top):
            typ_hw = str(hw.HardwareType)
            key = "%s | %s" % (typ_hw, hw.Name)
            if key in cfg.get("lhm_skip", []):
                continue
            if RUNDEN[0] < 3:
                try:
                    with open(MARK, "w", encoding="utf-8") as mf:
                        mf.write(key)
                except OSError:
                    pass
                if RUNDEN[0] == 0:
                    plog("Lese " + key)
            try:
                hw.Update()
            except Exception:
                continue
            if RUNDEN[0] < 3:
                try:
                    os.remove(MARK)
                except OSError:
                    pass
            for s in hw.Sensors:
                try:
                    st = str(s.SensorType)
                    v = s.Value
                    if v is None:
                        continue
                    v = float(v)
                    item = {"id": str(s.Identifier), "name": s.Name, "hw": hw.Name, "hwtyp": typ_hw, "wert": round(v, 1)}
                    if st == "Temperature":
                        out["temps"].append(item)
                    elif st == "Fan":
                        out["luefter"].append(item)
                    elif st == "Control":
                        out["steuer"].append(item)
                        if s.Control is not None:
                            ctl[str(s.Identifier)] = s.Control
                    elif st == "Load":
                        out["last"].append(item)
                    elif st == "Clock":
                        out["takt"].append(item)
                    elif st == "Power":
                        out["strom"].append(item)
                except Exception:
                    continue
    LHM["controls"] = ctl
    RUNDEN[0] += 1
    return out


def temp_quelle(sens, quelle):
    def best(f):
        w = [t["wert"] for t in sens["temps"] if f(t)]
        return max(w) if w else None
    cpu = best(lambda t: t["hwtyp"] == "Cpu" and ("Package" in t["name"] or "Tctl" in t["name"] or "Core" in t["name"] or "CPU" in t["name"]))
    if cpu is None:
        cpu = best(lambda t: t["hwtyp"] == "Cpu")
    gpu = best(lambda t: t["hwtyp"].startswith("Gpu") and "Core" in t["name"]) or best(lambda t: t["hwtyp"].startswith("Gpu"))
    if quelle == "gpu":
        return gpu
    if quelle == "max":
        w = [x for x in (cpu, gpu) if x is not None]
        return max(w) if w else None
    return cpu


def kurve_prozent(kurve, t):
    pts = sorted((float(a), float(b)) for a, b in kurve)
    if not pts:
        return None
    if t <= pts[0][0]:
        return pts[0][1]
    for (x0, y0), (x1, y1) in zip(pts, pts[1:]):
        if t <= x1:
            return y0 + (y1 - y0) * (t - x0) / ((x1 - x0) or 1)
    return pts[-1][1]


def luefter_alle_auto():
    for c in list(LHM["controls"].values()):
        try:
            c.SetDefault()
        except Exception:
            pass


def auto_einrichten(sens):
    """Erster Start: alle steuerbaren Luefter bekommen selbst eine ruhige, sichere Kurve (Quelle je nach Bauteil)."""
    if cfg.get("auto_fertig") or not sens["steuer"]:
        return
    with LOCK:
        for sc in sens["steuer"]:
            if sc["id"] not in cfg["luefter"]:
                cfg["luefter"][sc["id"]] = {"modus": "kurve", "fest": 50, "quelle": "gpu" if sc["hwtyp"].startswith("Gpu") else "cpu",
                                            "kurve": [[40, 30], [55, 40], [65, 55], [75, 75], [85, 100]]}
        cfg["auto_fertig"] = True
        save_cfg()
    plog("Automatisch eingerichtet: %d Lüftersteuerung(en) mit Kurve" % len(sens["steuer"]))


def luefter_regeln(sens):
    """Setzt die Luefter nach Modus. Sicherheit: bei Notfall-Temperatur immer 100 %, ohne Messwert -> Automatik des Mainboards."""
    ctl = LHM["controls"]
    notfall = float(cfg["schwellen"].get("notfall_temp", 92))
    heiss = temp_quelle(sens, "max")
    for cid, c in ctl.items():
        e = cfg["luefter"].get(cid) or {}
        modus = e.get("modus", "auto")
        try:
            if heiss is not None and heiss >= notfall:
                c.SetSoftware(100.0)
            elif modus == "fest":
                c.SetSoftware(max(20.0, min(100.0, float(e.get("fest", 50)))))
            elif modus == "kurve":
                t = temp_quelle(sens, e.get("quelle", "cpu"))
                p = kurve_prozent(e.get("kurve") or [], t) if t is not None else None
                if p is None:
                    c.SetDefault()
                else:
                    c.SetSoftware(max(20.0, min(100.0, p)))
            else:
                c.SetDefault()
        except Exception:
            pass


# ---------------------------------------------------------------- Messen
_net = {"t": 0, "rx": 0, "tx": 0, "down": 0.0, "up": 0.0}


def messen():
    cpu = psutil.cpu_percent(interval=None)
    vm = psutil.virtual_memory()
    disks = []
    for p in psutil.disk_partitions(all=False):
        if NT and "cdrom" in p.opts:
            continue
        try:
            u = psutil.disk_usage(p.mountpoint)
        except Exception:
            continue
        disks.append({"name": p.mountpoint, "gesamt": u.total, "frei": u.free, "prozent": u.percent})
    n = psutil.net_io_counters()
    now = time.time()
    if _net["t"]:
        dt = max(0.5, now - _net["t"])
        _net["down"] = (n.bytes_recv - _net["rx"]) / dt
        _net["up"] = (n.bytes_sent - _net["tx"]) / dt
    _net.update(t=now, rx=n.bytes_recv, tx=n.bytes_sent)
    sens = lhm_lesen()
    if LHM["ok"]:
        auto_einrichten(sens)
        luefter_regeln(sens)
    cput = temp_quelle(sens, "cpu")
    gput = temp_quelle(sens, "gpu")
    bat = None
    try:
        b = psutil.sensors_battery()
        if b:
            bat = {"prozent": round(b.percent), "netz": bool(b.power_plugged)}
    except Exception:
        pass
    freq = None
    try:
        f = psutil.cpu_freq()
        freq = round(f.current) if f else None
    except Exception:
        pass
    steuer = []
    for s in sens["steuer"]:
        e = cfg["luefter"].get(s["id"]) or {}
        steuer.append({"id": s["id"], "name": s["name"], "hw": s["hw"], "prozent": s["wert"], "modus": e.get("modus", "auto"),
                       "fest": e.get("fest", 50), "quelle": e.get("quelle", "cpu"),
                       "kurve": e.get("kurve") or [[40, 30], [60, 50], [80, 100]]})
    st = {
        "name": cfg["name"], "version": VERSION, "zeit": now, "system": platform.platform(), "start": psutil.boot_time(),
        "cpu": {"last": cpu, "temp": cput, "takt": freq, "kerne": psutil.cpu_count(logical=True)},
        "gpu": {"temp": gput},
        "ram": {"gesamt": vm.total, "frei": vm.available, "prozent": vm.percent},
        "platten": disks, "netz": {"down": round(_net["down"]), "up": round(_net["up"])},
        "temps": sens["temps"], "luefter": sens["luefter"], "steuer": steuer, "strom": sens["strom"],
        "akku": bat, "sensoren": LHM["ok"], "sensor_fehler": LHM["fehler"],
        "admin": ist_admin(), "schwellen": cfg["schwellen"],
        "programme": [{"i": i, "name": p.get("name", "")} for i, p in enumerate(cfg["programme"])],
    }
    return st, cput, gput, disks, vm


def ist_admin():
    if not NT:
        return os.geteuid() == 0 if hasattr(os, "geteuid") else False
    try:
        import ctypes
        return bool(ctypes.windll.shell32.IsUserAnAdmin())
    except Exception:
        return False


def warnungen_pruefen(cput, gput, disks, vm, st):
    s = cfg["schwellen"]
    aktiv = {}
    if cput is not None and cput >= float(s["cpu_temp"]):
        aktiv["cpu_temp"] = "Prozessor ist heiß: %.0f °C" % cput
    if gput is not None and gput >= float(s["gpu_temp"]):
        aktiv["gpu_temp"] = "Grafikkarte ist heiß: %.0f °C" % gput
    if vm.percent >= float(s["ram_prozent"]):
        aktiv["ram"] = "Arbeitsspeicher fast voll: %.0f %%" % vm.percent
    for d in disks:
        if d["gesamt"] > 2e9 and 100 - d["prozent"] <= float(s["platte_frei_prozent"]):
            aktiv["platte:" + d["name"]] = "Laufwerk %s fast voll: nur noch %.0f %% frei" % (d["name"], 100 - d["prozent"])
    # Luefter steht, obwohl er laufen sollte
    for sc in st["steuer"]:
        if sc["prozent"] >= 35:
            fans = [f for f in st["luefter"] if f["hw"] == sc["hw"]]
            if fans and all(f["wert"] < 50 for f in fans):
                aktiv["luefter:" + sc["hw"]] = "Lüfter von %s dreht nicht, obwohl er laufen sollte" % sc["hw"]
    with LOCK:
        for k in list(WARN):
            if k not in aktiv:
                del WARN[k]
        for k, t in aktiv.items():
            if k not in WARN:
                WARN[k] = {"key": k, "text": t, "seit": time.time()}
            else:
                WARN[k]["text"] = t


def mess_schleife():
    psutil.cpu_percent(interval=None)
    n = 0
    while not STOP.is_set():
        try:
            st, cput, gput, disks, vm = messen()
            warnungen_pruefen(cput, gput, disks, vm, st)
            with LOCK:
                STATUS.clear()
                STATUS.update(st)
                n += 1
                if n % 3 == 0:
                    HIST.append([int(time.time()), st["cpu"]["last"], st["ram"]["prozent"], cput, gput, st["netz"]["down"], st["netz"]["up"]])
                    del HIST[:-2160]
        except Exception as e:
            with LOCK:
                STATUS["fehler"] = str(e)[:200]
        STOP.wait(3.5)


# ---------------------------------------------------------------- Befehle
def _run(args):
    kw = {}
    if NT:
        kw["creationflags"] = 0x08000000     # kein Konsolenfenster
    subprocess.Popen(args, **kw)


def _taste(vk, n=1):
    import ctypes
    for _ in range(n):
        ctypes.windll.user32.keybd_event(vk, 0, 0, 0)
        ctypes.windll.user32.keybd_event(vk, 0, 2, 0)


def befehl(b):
    a = str(b.get("aktion", ""))
    verz = max(0, min(600, int(b.get("verzoegerung", 30) or 0)))
    if a in ("herunterfahren", "neustart", "ruhezustand", "standby", "sperren", "bildschirm_aus", "stumm", "lauter", "leiser") and not NT:
        raise RuntimeError("Nur unter Windows möglich")
    if a == "herunterfahren":
        _run(["shutdown", "/s", "/t", str(verz), "/c", "Herunterfahren per PC Steuerung"])
        return "PC fährt in %d Sekunden herunter" % verz
    if a == "neustart":
        _run(["shutdown", "/r", "/t", str(verz), "/c", "Neustart per PC Steuerung"])
        return "PC startet in %d Sekunden neu" % verz
    if a == "abbrechen":
        _run(["shutdown", "/a"])
        return "Herunterfahren/Neustart abgebrochen"
    if a == "ruhezustand":
        _run(["shutdown", "/h"])
        return "Ruhezustand"
    if a == "standby":
        _run(["rundll32.exe", "powrprof.dll,SetSuspendState", "0,1,0"])
        return "Standby"
    if a == "sperren":
        _run(["rundll32.exe", "user32.dll,LockWorkStation"])
        return "Bildschirm gesperrt"
    if a == "bildschirm_aus":
        import ctypes
        ctypes.windll.user32.SendMessageW(0xFFFF, 0x0112, 0xF170, 2)
        return "Bildschirm aus"
    if a == "stumm":
        _taste(0xAD)
        return "Stumm umgeschaltet"
    if a == "lauter":
        _taste(0xAF, 5)
        return "Lauter"
    if a == "leiser":
        _taste(0xAE, 5)
        return "Leiser"
    if a == "start":
        i = int(b.get("index", -1))
        with LOCK:
            progs = list(cfg["programme"])
        if not 0 <= i < len(progs):
            raise RuntimeError("Programm nicht in der Liste")
        p = progs[i]
        args = [p["pfad"]] + ([x for x in str(p.get("args", "")).split(" ") if x])
        _run(args)
        return "%s gestartet" % p.get("name", "Programm")
    if a == "beenden":
        pid = int(b.get("pid", 0))
        if pid in (0, 4, os.getpid()):
            raise RuntimeError("Dieser Prozess darf nicht beendet werden")
        p = psutil.Process(pid)
        if p.name().lower() in GESCHUETZT:
            raise RuntimeError("Systemprozess, wird nicht beendet")
        n = p.name()
        p.terminate()
        return "%s beendet" % n
    raise RuntimeError("Unbekannter Befehl")


GESCHUETZT = {"system", "system idle process", "csrss.exe", "wininit.exe", "winlogon.exe", "services.exe", "lsass.exe",
              "smss.exe", "svchost.exe", "dwm.exe", "explorer.exe", "registry", "memory compression", "pc-steuerung.exe"}


def prozesse():
    out = []
    for p in psutil.process_iter(["pid", "name", "memory_info", "cpu_percent"]):
        try:
            out.append({"pid": p.info["pid"], "name": p.info["name"] or "?", "ram": p.info["memory_info"].rss if p.info["memory_info"] else 0,
                        "geschuetzt": (p.info["name"] or "").lower() in GESCHUETZT})
        except Exception:
            pass
    out.sort(key=lambda x: -x["ram"])
    return out[:20]


def luefter_setzen(b):
    cid = str(b.get("id", ""))
    if cid not in LHM["controls"]:
        raise RuntimeError("Lüftersteuerung nicht gefunden (Programm als Administrator gestartet?)")
    modus = str(b.get("modus", "auto"))
    if modus not in ("auto", "fest", "kurve"):
        raise RuntimeError("Unbekannter Modus")
    e = {"modus": modus, "fest": max(20, min(100, int(b.get("fest", 50)))), "quelle": b.get("quelle") if b.get("quelle") in ("cpu", "gpu", "max") else "cpu"}
    k = b.get("kurve") or [[40, 30], [60, 50], [80, 100]]
    e["kurve"] = [[max(0, min(120, float(x))), max(20, min(100, float(y)))] for x, y in k][:8]
    with LOCK:
        cfg["luefter"][cid] = e
        save_cfg()
    if modus == "auto":
        try:
            LHM["controls"][cid].SetDefault()
        except Exception:
            pass


def schwellen_setzen(b):
    with LOCK:
        for k in cfg["schwellen"]:
            if k in b:
                cfg["schwellen"][k] = max(1, min(120, float(b[k])))
        save_cfg()



# ---------------------------------------------------------------- Bildschirmaufloesung (Windows)
def _devmode():
    import ctypes
    from ctypes import wintypes

    class DEVMODE(ctypes.Structure):
        _fields_ = [("dmDeviceName", ctypes.c_wchar * 32), ("dmSpecVersion", wintypes.WORD), ("dmDriverVersion", wintypes.WORD),
                    ("dmSize", wintypes.WORD), ("dmDriverExtra", wintypes.WORD), ("dmFields", wintypes.DWORD),
                    ("dmPositionX", ctypes.c_long), ("dmPositionY", ctypes.c_long), ("dmDisplayOrientation", wintypes.DWORD),
                    ("dmDisplayFixedOutput", wintypes.DWORD), ("dmColor", ctypes.c_short), ("dmDuplex", ctypes.c_short),
                    ("dmYResolution", ctypes.c_short), ("dmTTOption", ctypes.c_short), ("dmCollate", ctypes.c_short),
                    ("dmFormName", ctypes.c_wchar * 32), ("dmLogPixels", wintypes.WORD), ("dmBitsPerPel", wintypes.DWORD),
                    ("dmPelsWidth", wintypes.DWORD), ("dmPelsHeight", wintypes.DWORD), ("dmDisplayFlags", wintypes.DWORD),
                    ("dmDisplayFrequency", wintypes.DWORD), ("dmICMMethod", wintypes.DWORD), ("dmICMIntent", wintypes.DWORD),
                    ("dmMediaType", wintypes.DWORD), ("dmDitherType", wintypes.DWORD), ("dmReserved1", wintypes.DWORD),
                    ("dmReserved2", wintypes.DWORD), ("dmPanningWidth", wintypes.DWORD), ("dmPanningHeight", wintypes.DWORD)]
    d = DEVMODE()
    d.dmSize = ctypes.sizeof(DEVMODE)
    return d


def aufloesung_liste():
    if not NT:
        raise RuntimeError("Nur unter Windows möglich")
    import ctypes
    u = ctypes.windll.user32
    cur = _devmode()
    u.EnumDisplaySettingsW(None, -1, ctypes.byref(cur))
    modi = set()
    i = 0
    while True:
        d = _devmode()
        if not u.EnumDisplaySettingsW(None, i, ctypes.byref(d)):
            break
        if d.dmBitsPerPel >= 24 and d.dmPelsWidth >= 640:
            modi.add((int(d.dmPelsWidth), int(d.dmPelsHeight), int(d.dmDisplayFrequency)))
        i += 1
    return {"aktuell": [int(cur.dmPelsWidth), int(cur.dmPelsHeight), int(cur.dmDisplayFrequency)],
            "modi": [list(m) for m in sorted(modi, key=lambda m: (-m[0] * m[1], -m[2]))][:200]}


def aufloesung_setzen(b):
    """Stellt die Aufloesung des Hauptbildschirms ein (mit dem virtuellen Bildschirm auch ohne Monitor moeglich)."""
    if not NT:
        raise RuntimeError("Nur unter Windows möglich")
    import ctypes
    w, h = int(b.get("breite", 0)), int(b.get("hoehe", 0))
    f = int(b.get("hz", 60) or 60)
    if not (640 <= w <= 7680 and 480 <= h <= 4320):
        raise RuntimeError("Ungültige Auflösung")
    if [w, h, f] not in aufloesung_liste()["modi"]:
        # gleiche Groesse mit anderer Frequenz erlauben
        gl = [m for m in aufloesung_liste()["modi"] if m[0] == w and m[1] == h]
        if not gl:
            raise RuntimeError("Diese Auflösung bietet der Bildschirm nicht an. Beim virtuellen Bildschirm in vdd_settings.xml ergänzen.")
        f = gl[0][2]
    d = _devmode()
    ctypes.windll.user32.EnumDisplaySettingsW(None, -1, ctypes.byref(d))
    d.dmPelsWidth, d.dmPelsHeight, d.dmDisplayFrequency = w, h, f
    d.dmFields = 0x80000 | 0x100000 | 0x400000
    r = ctypes.windll.user32.ChangeDisplaySettingsExW(None, ctypes.byref(d), None, 1, None)   # 1 = CDS_UPDATEREGISTRY
    if r != 0:
        raise RuntimeError("Windows hat die Auflösung abgelehnt (Code %d)" % r)
    return "Auflösung %d×%d (%d Hz)" % (w, h, f)


# ---------------------------------------------------------------- Netzwerk
FAILS = {}


PAIR = {"busy": False, "t": 0}


def frage_erlauben(ip):
    if not NT:
        return False
    import ctypes
    text = "Ein Gerät im Heimnetz (%s) möchte sich mit der PC Steuerung verbinden (IP Monitor).\n\nDamit kann es Temperaturen sehen, Lüfter einstellen und den PC steuern.\n\nNur erlauben, wenn du das gerade selbst gestartet hast!" % ip
    return ctypes.windll.user32.MessageBoxW(0, text, "PC Steuerung: Verbinden?", 0x4 | 0x20 | 0x40000) == 6      # Ja-Nein, Fragezeichen, immer oben


def koppeln(ip):
    try:
        heim = ipaddress.ip_address(ip).is_private
    except ValueError:
        heim = False
    if cfg.get("auto_koppeln", True) and heim:
        plog("Automatisch gekoppelt mit " + ip)
        return {"token": cfg["token"], "name": cfg["name"], "port": cfg["port"]}
    if PAIR["busy"] or time.time() - PAIR["t"] < 10:
        raise RuntimeError("Gerade beschäftigt, bitte in 10 Sekunden noch einmal")
    PAIR["busy"] = True
    try:
        ok = frage_erlauben(ip)
    finally:
        PAIR["busy"] = False
        PAIR["t"] = time.time()
    if not ok:
        raise RuntimeError("Am PC wurde nicht erlaubt")
    plog("Gekoppelt mit " + ip)
    return {"token": cfg["token"], "name": cfg["name"], "port": cfg["port"]}


# ---------------------------------------------------------------- Virtueller Bildschirm: Auto-Optimierung mit Rueckfrage (60 s, sonst zurueck)
VDD_XML = r"C:\VirtualDisplayDriver\vdd_settings.xml"
BS_OFFEN = os.path.join(DATA, "bildschirm_offen.json")
BS = {"phase": "bereit", "text": "", "frist": 0, "bericht": [], "vorher": None, "nachher": None, "backup": ""}
BS_LOCK = threading.Lock()
BS_FRIST = 60


def _ps(cmd, timeout=60):
    kw = {"creationflags": 0x08000000} if NT else {}
    r = subprocess.run(["powershell.exe", "-NoProfile", "-ExecutionPolicy", "Bypass", "-Command", cmd], capture_output=True, text=True,
                       timeout=timeout, encoding="utf-8", errors="replace", **kw)
    return (r.stdout or "").strip()


def vdd_gpus():
    """Echte Grafikkarten (ohne virtuelle/Basic) mit Namen und Speicher."""
    try:
        j = json.loads(_ps("Get-CimInstance Win32_VideoController | Select-Object Name,AdapterRAM,Status | ConvertTo-Json -Compress") or "[]")
    except Exception:
        return []
    if isinstance(j, dict):
        j = [j]
    return [g for g in j if g.get("Name") and not re.search(r"virtual|mtt|basic|remote|parsec|idd|vdd", g["Name"], re.I)]


def vdd_zaehle():
    try:
        return int(_ps("@(Get-PnpDevice -Class Monitor -PresentOnly | Where-Object { $_.Status -eq 'OK' -and (($_.InstanceId + ' ' + $_.FriendlyName + ' ' + ($_.HardwareID -join ' ')) -match 'MTT|Virtual|IDD|VDD') }).Count") or 0)
    except Exception:
        return -1


def vdd_neustart():
    _ps("$v=@(Get-PnpDevice -Class Display | Where-Object { $_.FriendlyName -match 'Virtual Display|IddSample|MTT' -or $_.InstanceId -match 'ROOT\\\\DISPLAY|MTTVDD' }); "
        "foreach($d in $v){ Disable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false -ErrorAction SilentlyContinue; Start-Sleep -Seconds 3; "
        "Enable-PnpDevice -InstanceId $d.InstanceId -Confirm:$false -ErrorAction SilentlyContinue }; Start-Sleep -Seconds 6", 90)


def vdd_last(sek=6):
    return round(psutil.cpu_percent(interval=sek), 1)


def vdd_xml_setzen(anzahl, gpu_name):
    import xml.etree.ElementTree as ET
    baum = ET.parse(VDD_XML)
    w = baum.getroot()

    def kind(eltern, name):
        e = eltern.find(name)
        if e is None:
            e = ET.SubElement(eltern, name)
        return e
    kind(kind(w, "monitors"), "count").text = str(anzahl)
    if gpu_name:
        kind(kind(w, "gpu"), "friendlyname").text = gpu_name
    g = kind(w, "global")
    for r in g.findall("g_refresh_rate"):
        g.remove(r)
    ET.SubElement(g, "g_refresh_rate").text = "60"
    baum.write(VDD_XML, encoding="utf-8", xml_declaration=True)


def bs_speichern():
    try:
        with open(BS_OFFEN, "w", encoding="utf-8") as f:
            json.dump({"backup": BS["backup"], "frist": BS["frist"]}, f)
    except OSError:
        pass


def bs_zurueck(auto=False):
    with BS_LOCK:
        bak = BS.get("backup", "")
        if BS["phase"] != "warten" and not bak:
            raise RuntimeError("Nichts zum Zurücksetzen")
        if bak and os.path.exists(bak):
            import shutil
            shutil.copyfile(bak, VDD_XML)
        BS["phase"] = "zurueck"
        BS["text"] = "Automatisch zurückgesetzt (keine Eingabe in %d Sekunden)." % BS_FRIST if auto else "Zurückgesetzt."
    try:
        os.remove(BS_OFFEN)
    except OSError:
        pass
    vdd_neustart()
    plog("Bildschirm-Optimierung zurueckgesetzt" + (" (automatisch)" if auto else ""))
    return BS["text"]


def bs_timer(frist):
    while time.time() < frist:
        if STOP.wait(1):
            return
        with BS_LOCK:
            if BS["phase"] != "warten" or BS["frist"] != frist:
                return
    try:
        bs_zurueck(auto=True)
    except Exception as e:
        plog("Automatisches Zuruecksetzen fehlgeschlagen: %s" % e)


def bs_start(anzahl):
    if not NT:
        raise RuntimeError("Nur unter Windows möglich")
    if not os.path.exists(VDD_XML):
        raise RuntimeError("Virtual Display Driver nicht gefunden (%s fehlt). Bitte zuerst den Treiber installieren." % VDD_XML)
    with BS_LOCK:
        if BS["phase"] in ("laeuft", "warten"):
            raise RuntimeError("Läuft bereits")
        BS.update({"phase": "laeuft", "text": "Messe die Auslastung …", "bericht": [], "vorher": None, "nachher": None})
    threading.Thread(target=bs_arbeit, args=(max(1, min(2, int(anzahl or 2))),), daemon=True).start()


def bs_arbeit(anzahl):
    import shutil
    ber = BS["bericht"]
    try:
        BS["vorher"] = {"cpu": vdd_last(6), "monitore": vdd_zaehle()}
        ber.append("Vorher: Prozessor %s %%, virtuelle Monitore: %s" % (BS["vorher"]["cpu"], BS["vorher"]["monitore"]))
        gpus = vdd_gpus()
        gpu = max(gpus, key=lambda g: g.get("AdapterRAM") or 0)["Name"] if gpus else ""
        ber.append("Grafikkarte erkannt: " + (gpu or "keine – Treiber wählt selbst"))
        bak = VDD_XML + ".vorher-" + time.strftime("%Y%m%d-%H%M%S")
        shutil.copyfile(VDD_XML, bak)
        BS["backup"] = bak
        BS["text"] = "Stelle ein …"
        vdd_xml_setzen(anzahl, gpu)
        ber.append("Eingestellt: %d virtuelle(r) Monitor(e), nur 60 Hz, feste Grafikkarte" % anzahl)
        vdd_neustart()
        BS["text"] = "Messe nach der Änderung …"
        BS["nachher"] = {"cpu": vdd_last(6), "monitore": vdd_zaehle()}
        ber.append("Nachher: Prozessor %s %%, virtuelle Monitore: %s" % (BS["nachher"]["cpu"], BS["nachher"]["monitore"]))
        if BS["nachher"]["monitore"] != anzahl and BS["nachher"]["monitore"] >= 0:
            ber.append("Hinweis: erkannt wurden %s statt %d Monitoren" % (BS["nachher"]["monitore"], anzahl))
        with BS_LOCK:
            BS["frist"] = time.time() + BS_FRIST
            BS["phase"] = "warten"
            BS["text"] = "Fertig. Bitte prüfen, ob es flüssig läuft."
            frist = BS["frist"]
        bs_speichern()
        threading.Thread(target=bs_timer, args=(frist,), daemon=True).start()
    except Exception as e:
        ber.append("Fehler: %s" % str(e)[:200])
        try:
            if BS.get("backup") and os.path.exists(BS["backup"]):
                shutil.copyfile(BS["backup"], VDD_XML)
                vdd_neustart()
                ber.append("Einstellungen wurden zurückgesetzt.")
        except Exception:
            pass
        with BS_LOCK:
            BS["phase"] = "fehler"
            BS["text"] = "Fehlgeschlagen."


def bs_aufraeumen():
    """Beim Programmstart: war eine Optimierung offen (Programm beendet?), wird sie zurueckgesetzt."""
    try:
        with open(BS_OFFEN, encoding="utf-8") as f:
            o = json.load(f)
    except Exception:
        return
    BS["backup"] = o.get("backup", "")
    try:
        bs_zurueck(auto=True)
    except Exception:
        pass


def bildschirm_status():
    with BS_LOCK:
        d = dict(BS)
    d["rest"] = max(0, int(d["frist"] - time.time())) if d["phase"] == "warten" else 0
    d["vdd"] = os.path.exists(VDD_XML) if NT else False
    d.pop("backup", None)
    return d


def bildschirm_aktion(b):
    a = str(b.get("aktion", ""))
    if a == "start":
        bs_start(b.get("anzahl", 2))
        return {"ok": True}
    if a == "behalten":
        with BS_LOCK:
            if BS["phase"] != "warten":
                raise RuntimeError("Nichts zu bestätigen")
            BS["phase"] = "fertig"
            BS["text"] = "Behalten. Die neuen Einstellungen bleiben."
        try:
            os.remove(BS_OFFEN)
        except OSError:
            pass
        return {"ok": True}
    if a == "zurueck":
        bs_zurueck()
        return {"ok": True}
    raise RuntimeError("Unbekannte Aktion")


class Srv(ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        import traceback
        plog("Fehler bei Anfrage von %s: %s" % (client_address[0], traceback.format_exc()[-600:]))


def lokale_seite():
    """Die Steuerungsseite (gleiche wie in IP Monitor), hier direkt am PC: ohne PC-Liste, mit dem Code aus dem Link."""
    base = getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__)))
    try:
        with open(os.path.join(base, "pcs_page.html"), encoding="utf-8") as f:
            h = f.read()
    except OSError:
        return "<meta charset=utf-8><body style='font-family:sans-serif;padding:20px'>Die Oberfläche fehlt im Programm. Bitte IP Monitor verwenden (Menü → PC Steuerung)."
    ueber = r"""
const TOK=(new URLSearchParams(location.search).get('t'))||sessionStorage.getItem('pct')||'';sessionStorage.setItem('pct',TOK);
async function api(path,body){try{const r=await fetch(path,{method:body===undefined||body===null?'GET':'POST',headers:{'X-Token':TOK},body:body===undefined||body===null?undefined:JSON.stringify(body)});return await r.json()}catch(e){return{fehler:'Keine Verbindung zum Programm'}}}
async function suche(){}
async function loadPcs(){PCS=[{id:'local',name:''}];SEL='local';$('#chips').innerHTML='';poll()}
document.querySelector('a.zur').style.display='none';$('#main').insertAdjacentHTML('beforebegin','<div class="c"><h2>Für IP Monitor (Handy/Server)</h2><div class="s">Dort unter „PC Steuerung → PC hinzufügen“ eintragen:</div><div class="row"><span>IP-Adresse</span><b>__IP__</b></div><div class="row"><span>Anschluss (Port)</span><b>__PORT__</b></div><div class="row"><span>Zugangscode</span><b>'+TOK+'</b></div></div>');document.querySelector('#add').closest('.c').style.display='none';document.title='PC Steuerung';
loadPcs();
"""
    ueber = ueber.replace("__IP__", lokale_ip()).replace("__PORT__", str(cfg["port"]))
    i = h.rindex("loadPcs();")
    return h[:i] + ueber + h[i + len("loadPcs();"):]


class H(BaseHTTPRequestHandler):
    server_version = "PCSteuerung"

    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8"):
        b = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(b)

    def auth(self):
        ip = self.client_address[0]
        n, until = FAILS.get(ip, (0, 0))
        if until > time.time():
            return False
        t = self.headers.get("X-Token") or urllib.parse.parse_qs(urllib.parse.urlparse(self.path).query).get("t", [""])[0]
        ok = bool(t) and hmac.compare_digest(t.encode(), cfg["token"].encode())
        if ok:
            FAILS.pop(ip, None)
        else:
            FAILS[ip] = (n + 1, time.time() + 60 if n + 1 >= 5 else 0)
            time.sleep(0.4)
        return ok

    def do_GET(self):
        p = urllib.parse.urlparse(self.path).path
        if p in ("/", "/index.html"):
            return self.send(200, lokale_seite(), "text/html; charset=utf-8")
        if p == "/api/ping":
            return self.send(200, json.dumps({"pc_steuerung": True, "version": VERSION, "name": cfg["name"]}))
        if not self.auth():
            return self.send(401, json.dumps({"fehler": "Zugangscode falsch"}))
        with LOCK:
            if p == "/api/status":
                s = dict(STATUS)
                s["warnungen"] = list(WARN.values())
                return self.send(200, json.dumps(s, default=str))
            if p == "/api/verlauf":
                return self.send(200, json.dumps({"punkte": HIST[-360:]}))
        if p == "/api/bildschirm":
            return self.send(200, json.dumps(bildschirm_status()))
        if p == "/api/aufloesung":
            try:
                return self.send(200, json.dumps(aufloesung_liste()))
            except Exception as e:
                return self.send(400, json.dumps({"fehler": str(e)[:200]}))
        if p == "/api/prozesse":
            return self.send(200, json.dumps({"liste": prozesse()}))
        self.send(404, json.dumps({"fehler": "unbekannt"}))

    def do_POST(self):
        if urllib.parse.urlparse(self.path).path == "/api/koppeln":
            try:
                return self.send(200, json.dumps(koppeln(self.client_address[0])))
            except Exception as e:
                return self.send(403, json.dumps({"fehler": str(e)[:200]}))
        if not self.auth():
            return self.send(401, json.dumps({"fehler": "Zugangscode falsch"}))
        p = urllib.parse.urlparse(self.path).path
        try:
            n = int(self.headers.get("Content-Length") or 0)
            b = json.loads(self.rfile.read(min(n, 20000)) or b"{}")
            if p == "/api/bildschirm":
                return self.send(200, json.dumps(bildschirm_aktion(b)))
            if p == "/api/befehl":
                return self.send(200, json.dumps({"ok": True, "text": befehl(b)}))
            if p == "/api/luefter":
                luefter_setzen(b)
                return self.send(200, json.dumps({"ok": True}))
            if p == "/api/aufloesung":
                return self.send(200, json.dumps({"ok": True, "text": aufloesung_setzen(b)}))
            if p == "/api/schwellen":
                schwellen_setzen(b)
                return self.send(200, json.dumps({"ok": True}))
            return self.send(404, json.dumps({"fehler": "unbekannt"}))
        except Exception as e:
            return self.send(400, json.dumps({"fehler": str(e)[:200]}))


# ---------------------------------------------------------------- Start
def meldung(text, titel="PC Steuerung"):
    if NT:
        import ctypes
        ctypes.windll.user32.MessageBoxW(0, text, titel, 0x40)
    else:
        print(titel + ":\n" + text)


def oeffnen():
    """Oeffnet die Steuerung in einem eigenen Programmfenster (ohne Browser-Leiste, Edge/Chrome im App-Modus)."""
    url = "http://127.0.0.1:%d/?t=%s" % (int(cfg["port"]), cfg["token"])
    pf = [os.environ.get("ProgramFiles(x86)", ""), os.environ.get("ProgramFiles", ""), os.environ.get("LocalAppData", "")]
    for rel in (r"Microsoft\Edge\Application\msedge.exe", r"Google\Chrome\Application\chrome.exe"):
        for b in pf:
            exe = os.path.join(b, rel) if b else ""
            if exe and os.path.exists(exe):
                try:
                    subprocess.Popen([exe, "--app=" + url, "--window-size=430,760", "--user-data-dir=" + os.path.join(DATA, "fenster")],
                                     creationflags=0x08000000 if NT else 0)
                    return
                except Exception:
                    pass
    import webbrowser
    webbrowser.open(url)


def code_zeigen():
    meldung("Diese Angaben trägst du in IP Monitor ein (Menü → PC Steuerung → PC hinzufügen):\n\nIP-Adresse: %s\nAnschluss (Port): %d\nZugangscode: %s" % (
        lokale_ip(), cfg["port"], cfg["token"]))


def tray(srv):
    """Symbol bei der Uhr: Klick oeffnet die Steuerung im Browser."""
    import pystray
    from PIL import Image, ImageDraw
    bild = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(bild)
    d.rounded_rectangle((4, 8, 60, 44), 6, fill=(47, 107, 255, 255))
    d.rectangle((10, 14, 54, 38), fill=(255, 255, 255, 255))
    d.rectangle((26, 44, 38, 54), fill=(47, 107, 255, 255))
    d.rectangle((16, 54, 48, 58), fill=(47, 107, 255, 255))
    d.polygon([(14, 32), (22, 32), (27, 22), (33, 34), (38, 26), (50, 26), (50, 28), (39, 28), (33, 38), (27, 26), (24, 34), (14, 34)], fill=(47, 107, 255, 255))

    def beenden(icon, item):
        STOP.set()
        luefter_alle_auto()
        icon.stop()
        os._exit(0)

    menue = pystray.Menu(
        pystray.MenuItem("Steuerung öffnen", lambda i, it: oeffnen(), default=True),
        pystray.MenuItem("Zugangscode anzeigen", lambda i, it: code_zeigen()),
        pystray.MenuItem("Beenden", beenden))
    pystray.Icon("pc-steuerung", bild, "PC Steuerung", menue).run()


def lokale_ip():
    try:
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
            s.connect(("8.8.8.8", 80))
            return s.getsockname()[0]
    except Exception:
        return "127.0.0.1"


def main():
    load_cfg()
    crash_pruefen()
    if "--code" in sys.argv:
        t = "Diese Angaben trägst du in IP Monitor ein (Menü → PC Steuerung → PC hinzufügen):\n\nIP-Adresse: %s\nAnschluss (Port): %d\nZugangscode: %s\n\nDer Code steht auch in:\n%s" % (
            lokale_ip(), cfg["port"], cfg["token"], CFG_PATH)
        if NT:
            try:
                subprocess.run(["clip"], input=cfg["token"].encode("ascii"), creationflags=0x08000000, check=False)
                t += "\n\n(Der Zugangscode wurde in die Zwischenablage kopiert.)"
            except Exception:
                pass
        meldung(t)
        return
    if "--oeffnen" in sys.argv:
        oeffnen()
        return
    if "--config" in sys.argv:
        if NT:
            os.startfile(CFG_PATH)
        else:
            print(CFG_PATH)
        return
    try:
        srv = Srv(("0.0.0.0", int(cfg["port"])), H)
    except OSError:
        if "--still" not in sys.argv:
            oeffnen()   # laeuft schon: Programmfenster oeffnen
        return
    plog("Start Version " + VERSION)
    threading.Thread(target=srv.serve_forever, daemon=True).start()      # zuerst erreichbar, auch wenn die Sensoren haengen
    threading.Thread(target=lhm_start, daemon=True).start()
    threading.Thread(target=bs_aufraeumen, daemon=True).start()
    threading.Thread(target=mess_schleife, daemon=True).start()
    if "--still" not in sys.argv and "--test" not in sys.argv:
        threading.Timer(1.5, oeffnen).start()      # von Hand gestartet: Fenster gleich zeigen
    if "--test" in sys.argv:
        time.sleep(8)
        print("SENSOREN:", STATUS.get("sensoren"), "| FEHLER:", STATUS.get("sensor_fehler"), "| Temperaturen:", len(STATUS.get("temps", [])), "| Luefter:", len(STATUS.get("luefter", [])), "| Steuerungen:", len(STATUS.get("steuer", [])))
        return
    if NT:
        try:
            tray(srv)
            return
        except Exception as e:
            plog("Symbol bei der Uhr nicht moeglich: %s" % e)
    try:
        while not STOP.wait(3600):
            pass
    finally:
        luefter_alle_auto()


if __name__ == "__main__":
    main()
