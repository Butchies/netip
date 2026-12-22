# -*- coding: utf-8 -*-
"""Schein-Herunterfahren: schwarzes Bild auf allen Monitoren, Maus/Tastatur 5 Minuten gesperrt, Eintrag im Protokoll.
Notausgang: Strg+Alt+Entf hebt die Sperre auf (Windows), danach beendet Esc das schwarze Bild."""
import ctypes
import os
import subprocess
import sys
import time
import tkinter as tk

MINUTEN = 5
TEXT = "Sie können die Bildschirme jetzt ausschalten."
POLICY = r"Software\Microsoft\Windows\CurrentVersion\Policies\Explorer"
NT = os.name == "nt"


def log_datei(ordner):
    return os.path.join(ordner, "schwarzbild.log")


def merke(ordner, text):
    with open(log_datei(ordner), "a", encoding="utf-8") as f:
        f.write(time.strftime("%d.%m.%Y %H:%M:%S") + "  " + text + "\n")


def verlauf(ordner, n=15):
    try:
        with open(log_datei(ordner), encoding="utf-8") as f:
            return f.read().splitlines()[-n:][::-1]
    except OSError:
        return []


def befehl():
    """Programm und Argumente, mit denen sich das schwarze Bild starten laesst."""
    if getattr(sys, "frozen", False):
        return sys.executable, "--schwarz"
    skript = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ip_monitor.py")
    return sys.executable, f'"{skript}" --schwarz'


def starten():
    """Als Administrator starten (noetig fuer die Eingabesperre)."""
    exe, args = befehl()
    if ctypes.windll.shell32.ShellExecuteW(None, "runas", exe, args, None, 1) <= 32:
        raise RuntimeError("Abgebrochen (Administrator-Rückfrage mit Ja bestätigen)")


def knopf_ausgeblendet():
    if not NT:
        return False
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, POLICY) as k:
            return winreg.QueryValueEx(k, "NoClose")[0] == 1
    except OSError:
        return False


def knopf_setzen(ausblenden):
    """Windows-Richtlinie NoClose (Herunterfahren, Neustart, Energie sparen) setzen oder entfernen."""
    key = "HKCU\\" + POLICY
    args = (f"'add','{key}','/v','NoClose','/t','REG_DWORD','/d','1','/f'" if ausblenden
            else f"'delete','{key}','/v','NoClose','/f'")
    subprocess.run(["powershell", "-NoProfile", "-Command",
                    f"Start-Process reg -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList {args}"],
                   timeout=120, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if knopf_ausgeblendet() != ausblenden:
        raise RuntimeError("Nicht geändert (Administrator-Rückfrage mit Ja bestätigen)")


def desktop_verknuepfung():
    exe, args = befehl()
    q = lambda s: s.replace("'", "''")
    ps = ("$d=[Environment]::GetFolderPath('Desktop');"
          "$s=(New-Object -ComObject WScript.Shell).CreateShortcut((Join-Path $d 'Herunterfahren.lnk'));"
          f"$s.TargetPath='{q(exe)}';$s.Arguments='{q(args)}';$s.IconLocation='shell32.dll,27';$s.Save()")
    r = subprocess.run(["powershell", "-NoProfile", "-Command", ps], timeout=60,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
    if r.returncode:
        raise RuntimeError("Verknüpfung konnte nicht erstellt werden")


def zeigen(ordner, sekunden=MINUTEN * 60):
    user32 = kernel32 = None
    if NT:
        user32, kernel32 = ctypes.windll.user32, ctypes.windll.kernel32
        user32.SetProcessDPIAware()
    root = tk.Tk()
    root.configure(bg="black", cursor="none")
    if NT:                                             # alle Monitore
        x, y, w, h = (user32.GetSystemMetrics(i) for i in (76, 77, 78, 79))
        pw, ph = user32.GetSystemMetrics(0), user32.GetSystemMetrics(1)
    else:
        x, y, w, h = 0, 0, root.winfo_screenwidth(), root.winfo_screenheight()
        pw, ph = w, h
    root.overrideredirect(True)
    root.geometry(f"{w}x{h}{x:+d}{y:+d}")
    root.attributes("-topmost", True)
    tk.Label(root, text=TEXT, bg="black", fg="#E8A33D", font=("Segoe UI", 26)).place(x=-x + pw // 2, y=-y + ph // 2, anchor="center")
    start = time.time()
    gesperrt = False

    def ende(grund="Zeit abgelaufen"):
        if user32:
            user32.BlockInput(False)
            kernel32.SetThreadExecutionState(0x80000000)
        merke(ordner, f"Ende nach {int(time.time() - start)} Sek. ({grund})")
        root.destroy()

    def vorne():
        root.lift()
        root.attributes("-topmost", True)
        root.after(500, vorne)

    root.bind("<Escape>", lambda e: ende("mit Esc abgebrochen"))
    root.protocol("WM_DELETE_WINDOW", lambda: None)
    root.update()
    root.focus_force()
    if user32:
        kernel32.SetThreadExecutionState(0x80000003)      # PC und Bildschirm bleiben an
        gesperrt = bool(user32.BlockInput(True))
    merke(ordner, f"Schwarzes Bild gestartet, Eingabesperre: {'ja' if gesperrt else 'nein'}")
    root.after(int(sekunden * 1000), ende)
    vorne()
    root.mainloop()
