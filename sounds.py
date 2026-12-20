# -*- coding: utf-8 -*-
"""Toene fuer IP Monitor: eigene synthetisierte Klaenge, Windows-Systemtoene, eigene WAV-Dateien.
Alles getrennt vom Rest, damit Toene einzeln pro Ereignis und pro Geraet gewaehlt werden koennen."""
import array
import math
import os
import shutil
import subprocess
import wave

IS_WIN = os.name == "nt"
RATE = 22050
TONE_DIR = ""

# (ID, Anzeigename)  - ID "" bedeutet kein Ton
GENERATED = [
    ("g_online", "Aufsteigend (online)"), ("g_sanft", "Sanfter Ton"), ("g_glocke", "Glocke"),
    ("g_neu", "Funkeln (neues Gerät)"), ("g_offline", "Absteigend (offline)"), ("g_alarm", "Alarm"),
    ("g_doppel", "Doppelpiep"), ("g_tief", "Tiefer Ton"), ("g_start", "Start-Klang"),
]
SYSTEM = [("s_SystemAsterisk", "Windows: Hinweis"), ("s_SystemExclamation", "Windows: Warnung"),
          ("s_SystemHand", "Windows: Kritischer Fehler"), ("s_SystemQuestion", "Windows: Frage"),
          ("s_SystemDefault", "Windows: Standard")]


def _env(t, dur, attack=0.004, decay=3.0):
    a = min(attack, dur / 4)
    return min(1.0, t / a) * math.exp(-decay * t / dur) if t < dur else 0.0


def _note(freq, dur, kind="bell", vol=0.6):
    n = int(dur * RATE)
    out = []
    for i in range(n):
        t = i / RATE
        if kind == "bell":
            v = (math.sin(2 * math.pi * freq * t) + 0.45 * math.sin(2 * math.pi * freq * 2.76 * t) * math.exp(-5 * t)
                 + 0.2 * math.sin(2 * math.pi * freq * 5.4 * t) * math.exp(-9 * t))
            e = _env(t, dur, 0.003, 4.2)
        elif kind == "square":
            v = 1.0 if math.sin(2 * math.pi * freq * t) >= 0 else -1.0
            e = _env(t, dur, 0.005, 0.6)
        else:                                            # weich
            v = math.sin(2 * math.pi * freq * t) + 0.25 * math.sin(2 * math.pi * freq * 2 * t)
            e = _env(t, dur, 0.02, 3.2)
        out.append(v * e * vol)
    return out


def _mix(parts, total, target=0.85):
    buf = [0.0] * int(total * RATE)
    for start, samples in parts:
        s0 = int(start * RATE)
        for i, v in enumerate(samples):
            if s0 + i < len(buf):
                buf[s0 + i] += v
    peak = max(1e-9, max(abs(x) for x in buf))
    g = target / peak
    return array.array("h", [int(max(-1, min(1, x * g)) * 32767) for x in buf])


def _spec(sid):
    if sid == "g_online":
        return _mix([(0.0, _note(523.25, 0.45)), (0.13, _note(659.25, 0.45)), (0.26, _note(783.99, 0.7))], 1.0)
    if sid == "g_sanft":
        return _mix([(0.0, _note(659.25, 0.6, "soft", 0.5)), (0.2, _note(987.77, 0.7, "soft", 0.4))], 0.95, 0.5)
    if sid == "g_glocke":
        return _mix([(0.0, _note(880.0, 1.4))], 1.4)
    if sid == "g_neu":
        return _mix([(i * 0.09, _note(f, 0.5, "bell", 0.45)) for i, f in enumerate((1318.5, 1760.0, 2093.0, 1760.0, 2637.0))], 1.1)
    if sid == "g_offline":
        return _mix([(0.0, _note(392.0, 0.5, "soft")), (0.2, _note(329.63, 0.5, "soft")), (0.4, _note(261.63, 0.8, "soft"))], 1.3)
    if sid == "g_alarm":
        return _mix([(i * 0.2, _note(880.0 if i % 2 == 0 else 660.0, 0.19, "square", 0.5)) for i in range(6)], 1.25)
    if sid == "g_doppel":
        return _mix([(0.0, _note(1000.0, 0.12, "square", 0.4)), (0.2, _note(1000.0, 0.12, "square", 0.4))], 0.4)
    if sid == "g_tief":
        return _mix([(0.0, _note(196.0, 0.9, "soft", 0.8))], 0.9)
    if sid == "g_start":
        return _mix([(0.0, _note(523.25, 0.5)), (0.12, _note(659.25, 0.5)), (0.24, _note(783.99, 0.5)),
                     (0.36, _note(1046.5, 1.4))], 1.8)
    return None


def init(data_dir):
    """Eigene Toene als WAV-Dateien anlegen (einmalig)."""
    global TONE_DIR
    TONE_DIR = os.path.join(data_dir, "toene")
    os.makedirs(TONE_DIR, exist_ok=True)
    for sid, _ in GENERATED:
        p = os.path.join(TONE_DIR, sid + ".wav")
        if not os.path.exists(p):
            data = _spec(sid)
            tmp = p + ".tmp"
            with wave.open(tmp, "wb") as w:
                w.setnchannels(1)
                w.setsampwidth(2)
                w.setframerate(RATE)
                w.writeframes(data.tobytes())
            os.replace(tmp, p)


def media_sounds():
    """Wav-Dateien aus dem Windows-Medienordner."""
    d = os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Media")
    out = []
    try:
        for fn in sorted(os.listdir(d)):
            if fn.lower().endswith(".wav") and not fn.lower().startswith(("speech", "windows logon", "windows logoff")):
                out.append(("w_" + fn, "Windows: " + fn[:-4].replace("Windows ", "")))
    except Exception:
        pass
    return out[:70]


def library(custom=()):
    """Alle waehlbaren Toene: [(id, name)]."""
    lib = list(GENERATED) + (SYSTEM if IS_WIN else []) + media_sounds()
    for p in custom:
        lib.append(("f_" + p, "Eigene Datei: " + os.path.basename(p)))
    return lib


def label(sid, custom=()):
    if not sid:
        return "Kein Ton"
    return dict(library(custom)).get(sid, sid)


def path_of(sid):
    if sid.startswith("g_"):
        return os.path.join(TONE_DIR, sid + ".wav")
    if sid.startswith("w_"):
        return os.path.join(os.environ.get("WINDIR", r"C:\Windows"), "Media", sid[2:])
    if sid.startswith("f_"):
        return sid[2:]
    return ""


def play(sid):
    """Ton abspielen (nicht blockierend). Gibt True zurueck, wenn eine Wiedergabe gestartet wurde."""
    if not sid:
        return False
    try:
        if IS_WIN:
            import winsound
            if sid.startswith("s_"):
                winsound.PlaySound(sid[2:], winsound.SND_ALIAS | winsound.SND_ASYNC)
                return True
            p = path_of(sid)
            if p and os.path.exists(p):
                winsound.PlaySound(p, winsound.SND_FILENAME | winsound.SND_ASYNC)
                return True
            return False
        p = path_of(sid)
        for prog in ("paplay", "aplay", "afplay"):
            exe = shutil.which(prog)
            if exe and p and os.path.exists(p):
                subprocess.Popen([exe, "-q", p] if prog == "aplay" else [exe, p],
                                 stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
                return True
    except Exception:
        pass
    return False
