# -*- coding: utf-8 -*-
"""Anmeldung nach dem Standby und Sperrbild: Stand pruefen und umschalten (nur Windows)."""
import base64
import re
import subprocess

POLICY = r"SOFTWARE\Policies\Microsoft\Windows\Personalization"
OHNE_FENSTER = getattr(subprocess, "CREATE_NO_WINDOW", 0)


def lese_consolelock(text):
    """Aus der powercfg-Ausgabe (jede Sprache) die Werte fuer Netz und Akku: (ac, dc), sonst None."""
    werte = re.findall(r"0x[0-9a-fA-F]{8}", text or "")
    if len(werte) < 2 or "0e796bdb-100d-47d6-a2d5-f7d2daa51f51" not in text.lower():
        return None
    return int(werte[-2], 16), int(werte[-1], 16)


def pruefen():
    """{'anmeldung': True/False/None, 'sperrbild': True/False}"""
    r = subprocess.run(["powercfg", "/qh", "SCHEME_CURRENT", "SUB_NONE", "CONSOLELOCK"], capture_output=True,
                       timeout=30, creationflags=OHNE_FENSTER)
    w = lese_consolelock(r.stdout.decode("cp850", "replace"))
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, POLICY, 0, winreg.KEY_READ | winreg.KEY_WOW64_64KEY) as k:
            sperrbild = winreg.QueryValueEx(k, "NoLockScreen")[0] != 1
    except OSError:
        sperrbild = True
    return {"anmeldung": None if w is None else any(w), "sperrbild": sperrbild}


def setzen(mit_anmeldung):
    """Mit Administrator-Rueckfrage umschalten, danach neu pruefen."""
    v = 1 if mit_anmeldung else 0
    key = "HKLM\\" + POLICY
    script = (f"powercfg /SETACVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK {v}\n"
              f"powercfg /SETDCVALUEINDEX SCHEME_CURRENT SUB_NONE CONSOLELOCK {v}\n"
              "powercfg /SETACTIVE SCHEME_CURRENT\n")
    script += (f'reg delete "{key}" /v NoLockScreen /f\n' if mit_anmeldung
               else f'reg add "{key}" /v NoLockScreen /t REG_DWORD /d 1 /f\n')
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    subprocess.run(["powershell", "-NoProfile", "-Command",
                    "Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "
                    f"'-NoProfile','-EncodedCommand','{enc}'"], timeout=120, creationflags=OHNE_FENSTER)
    stand = pruefen()
    if stand["sperrbild"] != mit_anmeldung or stand["anmeldung"] not in (mit_anmeldung, None):
        raise RuntimeError("Nicht geändert (Administrator-Rückfrage mit Ja bestätigen)")
    return stand
