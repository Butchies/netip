# -*- coding: utf-8 -*-
"""IP Monitor - Fenster-Programm (ohne Browser). Ueberwacht Geraete per IP, lokal auf diesem PC oder
von einem NAS-Server aus (Einstellungen -> Verbindung)."""
import tempfile
import base64
import json
import math
import os
import queue
import random
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import tkinter as tk
import urllib.request
from tkinter import filedialog, messagebox, ttk

import customtkinter as ctk

import anmeldung
import funk
import gui_kit as K
import monitor_core as core
import schwarzbild
import sounds
from gui_kit import C, ANIM, card, button, badge, label, font, PulseDot, Hero, Chart, Spark, IPGrid, mix

VERSION = core.VERSION
DATA_DIR = core.DATA_DIR
GUIF = os.path.join(DATA_DIR, "oberflaeche.json")
LOCALTOKEN = os.path.join(DATA_DIR, "lokal.token")
CTRL_PORT = 8767
FROZEN = getattr(sys, "frozen", False)


def res_path(name):
    return os.path.join(getattr(sys, "_MEIPASS", os.path.dirname(os.path.abspath(__file__))), name)


# ---------------------------------------------------------------- Einstellungen der Oberflaeche
GUI_DEFAULT = {"ansicht": "neu", "scale": 0.85, "mode": "lokal", "nas_url": "", "nas_token": "", "nas_insecure": False, "custom_sounds": []}


def load_gui():
    g = dict(GUI_DEFAULT)
    try:
        with open(GUIF, encoding="utf-8") as f:
            g.update(json.load(f))
    except Exception:
        pass
    return g


def save_gui(g):
    try:
        with open(GUIF, "w", encoding="utf-8") as f:
            json.dump(g, f, indent=1, ensure_ascii=False)
        os.chmod(GUIF, 0o600)
    except Exception:
        pass


# ---------------------------------------------------------------- Verbindung zum Ueberwachungs-Kern (lokal oder NAS)
class ApiError(Exception):
    pass


class ApiAuth(ApiError):
    pass


class Api:
    def __init__(self, base, token="", insecure=False):
        self.base, self.token = base.rstrip("/"), token
        self.ctx = None
        if base.startswith("https") and insecure:
            import ssl
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    def req(self, path, body=None, timeout=8, raw=False):
        data = None if body is None else json.dumps(body).encode("utf-8")
        r = urllib.request.Request(self.base + path, data=data, method="GET" if body is None else "POST",
                                   headers={"X-Token": self.token, "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(r, timeout=timeout, context=self.ctx) as resp:
                b = resp.read()
        except urllib.error.HTTPError as e:
            if e.code == 401:
                raise ApiAuth("Zugangscode falsch")
            raise ApiError(f"Serverfehler {e.code}")
        except Exception as e:
            raise ApiError(str(e))
        if raw:
            return b
        j = json.loads(b or b"{}")
        if isinstance(j, dict) and j.get("fehler"):
            raise ApiError(j["fehler"])
        return j


# ---------------------------------------------------------------- Formate
def fmt_rate(b):
    if b is None:
        return "–"
    for u in ("B/s", "KB/s", "MB/s", "GB/s"):
        if b < 1024 or u == "GB/s":
            return f"{b:.0f} {u}" if u == "B/s" else f"{b:.1f} {u}"
        b /= 1024


def fmt_bytes(b):
    for u in ("B", "KB", "MB", "GB", "TB"):
        if b < 1024 or u == "TB":
            return f"{b:.0f} {u}" if u == "B" else f"{b:.1f} {u}"
        b /= 1024


def fmt_dur(sec):
    return core.dur_txt(sec) if sec else "–"


def fmt_ts(ts):
    return time.strftime("%d.%m. %H:%M", time.localtime(ts)) if ts else "–"


def ago(ts):
    s = max(0, time.time() - ts)
    return "gerade eben" if s < 60 else f"vor {int(s // 60)} Min" if s < 3600 else f"vor {int(s // 3600)} Std" if s < 172800 else f"vor {int(s // 86400)} Tagen"


def dev_name(d):
    return d.get("name") or d.get("auto") or d["ip"]


PRIO_COL = {"hoch": (C["bad"], C["badbg"]), "normal": (C["blue2"], C["sky"]), "niedrig": (C["mu"], "#EEF2F8"), "aus": ("#8896AE", "#F1F3F7")}
PRIO_TXT = {"hoch": "Hoch", "normal": "Normal", "niedrig": "Niedrig", "aus": "Aus"}


class Seg(ctk.CTkSegmentedButton):
    """Auswahlschalter: gewaehlter Eintrag blau mit weisser Schrift, die anderen hell."""

    def __init__(self, master, values, command=None, **kw):
        self._user_cmd = command
        super().__init__(master, values=values, command=self._cb, **kw)

    def _recolor(self):
        cur = self.get()
        for v, b in self._buttons_dict.items():
            try:
                b.configure(text_color="white" if v == cur else C["ink"])
            except Exception:
                pass

    def _cb(self, v):
        self._recolor()
        if self._user_cmd:
            self._user_cmd(v)

    def set(self, v, *a, **k):
        super().set(v, *a, **k)
        self._recolor()


# ---------------------------------------------------------------- Listen ohne Flackern aktualisieren
class RowList:
    def __init__(self, parent, factory, empty_text="", pady=3):
        self.parent, self.factory, self.pady = parent, factory, pady
        self.rows, self.order = {}, []
        self.empty = label(parent, empty_text, 13, color=C["mu"], anchor="w", justify="left")

    def sync(self, items, key):
        keys = [key(i) for i in items]
        for k in list(self.rows):
            if k not in keys:
                self.rows.pop(k).destroy()
                self.order = []
        for it in items:
            k = key(it)
            if k not in self.rows:
                self.rows[k] = self.factory(self.parent, it)
                self.order = []
            self.rows[k].update(it)
        if keys != self.order:
            for r in self.rows.values():
                r.pack_forget()
            for k in keys:
                self.rows[k].pack(fill="x", pady=self.pady)
            self.order = keys
        if keys:
            self.empty.pack_forget()
        elif not self.empty.winfo_ismapped():
            self.empty.pack(fill="x", pady=8)


class Toast(ctk.CTkLabel):
    def __init__(self, root):
        super().__init__(root, text="", fg_color=C["ink"], text_color="white", corner_radius=14, font=font(13, "bold"), height=40)
        self.job = None

    def show(self, text, bad=False):
        self.configure(text="   " + text + "   ", fg_color=C["bad"] if bad else C["ink"])
        self.place(relx=0.5, rely=1.0, y=-34, anchor="s")
        self.lift()
        if self.job:
            self.after_cancel(self.job)
        self.job = self.after(2600, self.place_forget)


# ---------------------------------------------------------------- Seiten-Grundgeruest
class Page(ctk.CTkFrame):
    title, subtitle = "", ""

    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app = app
        self.scroll = ctk.CTkScrollableFrame(self, fg_color="transparent", corner_radius=0,
                                             scrollbar_button_color=C["sky2"], scrollbar_button_hover_color=C["blue"])
        self.scroll.pack(fill="both", expand=True, padx=(0, 6))
        self.body = self.scroll
        h = ctk.CTkFrame(self.body, fg_color="transparent")
        h.pack(fill="x", pady=(6, 14), padx=4)
        label(h, self.title, 28, "bold", anchor="w").pack(anchor="w")
        self.sublbl = label(h, self.subtitle, 13, color=C["mu"], anchor="w")
        self.sublbl.pack(anchor="w")
        self.build()

    def build(self):
        pass

    def refresh(self):
        pass

    def section(self, title, hint=None, **kw):
        c = card(self.body, **kw)
        c.pack(fill="x", pady=7, padx=4)
        top = ctk.CTkFrame(c, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(16, 6))
        label(top, title, 16, "bold", anchor="w").pack(side="left")
        if hint:
            label(c, hint, 12, color=C["mu"], anchor="w", justify="left", wraplength=800).pack(fill="x", padx=20, pady=(0, 6))
        inner = ctk.CTkFrame(c, fg_color="transparent")
        inner.pack(fill="x", padx=20, pady=(2, 16))
        c.top, c.inner = top, inner
        return c


class Tile(ctk.CTkFrame):
    def __init__(self, master, title, color):
        super().__init__(master, fg_color="white", corner_radius=18, border_width=1, border_color=C["line"])
        self.color = color
        label(self, title.upper(), 11, "bold", C["mu"], anchor="w").pack(fill="x", padx=18, pady=(14, 0))
        self.val = label(self, "–", 32, "bold", color, anchor="w")
        self.val.pack(fill="x", padx=18)
        self.sub = label(self, "", 12, color=C["mu"], anchor="w")
        self.sub.pack(fill="x", padx=18, pady=(0, 14))
        self.cur = None

    def set(self, v, sub=""):
        if (v, sub) != self.cur:
            self.cur = (v, sub)
            self.val.configure(text=str(v))
            self.sub.configure(text=sub)


class DevRow(ctk.CTkFrame):
    def __init__(self, master, d, app, manage=False):
        super().__init__(master, fg_color="white", corner_radius=14, border_width=1, border_color=C["line"])
        self.app, self.ip, self.c = app, d["ip"], {}
        self.grid_columnconfigure(1, weight=1)
        self.dot = PulseDot(self, "white")
        self.dot.grid(row=0, column=0, rowspan=2, padx=(16, 8), pady=10)
        self.name = label(self, "", 14, "bold", anchor="w")
        self.name.grid(row=0, column=1, sticky="sw", pady=(9, 0))
        self.sub = label(self, "", 11, color=C["mu"], anchor="w")
        self.sub.grid(row=1, column=1, sticky="nw", pady=(0, 9))
        self.prio = badge(self, "", C["blue2"], C["sky"])
        self.prio.grid(row=0, column=2, rowspan=2, padx=8)
        self.stat = label(self, "", 13, "bold", anchor="e", width=150)
        self.stat.grid(row=0, column=3, rowspan=2, padx=8)
        col = 4
        self.btns = []
        b = button(self, "Info", lambda: app.show_info(self.ip), "soft", width=64, height=32)
        b.grid(row=0, column=col, rowspan=2, padx=(4, 4))
        if manage:
            button(self, "Umbenennen", self.rename, "ghost", width=100, height=32).grid(row=0, column=col + 1, rowspan=2, padx=4)
            button(self, "Entfernen", self.remove, "danger", width=84, height=32).grid(row=0, column=col + 2, rowspan=2, padx=(4, 14))
        else:
            ctk.CTkFrame(self, width=10, height=1, fg_color="transparent").grid(row=0, column=col + 1)
        for w in (self, self.name, self.sub, self.stat):
            w.bind("<Button-1>", lambda e: app.show_info(self.ip))

    def _set(self, key, widget, **kw):
        if self.c.get(key) != kw:
            self.c[key] = kw
            widget.configure(**kw)

    def update(self, d):
        st = d.get("status")
        self.dot.set(st)
        self._set("n", self.name, text=dev_name(d))
        mac = f"  ·  {d['verf']} % erreichbar" if d.get("verf") is not None else ""
        self._set("s", self.sub, text=d["ip"] + mac)
        fg, bg = PRIO_COL.get(d.get("prio", "normal"))
        self._set("p", self.prio, text=PRIO_TXT.get(d.get("prio", "normal"), "Normal"), text_color=fg, fg_color=bg)
        if st == "EIN":
            t = f"EIN  {d.get('dauer', '')}" + (f" · {d['ms']:.0f} ms" if d.get("ms") else "")
            self._set("t", self.stat, text=t, text_color=C["ok"])
        elif st == "AUS":
            self._set("t", self.stat, text=f"AUS  {fmt_dur(time.time() - d['since']) if d.get('since') else ''}", text_color=C["bad"])
        else:
            self._set("t", self.stat, text="prüfe …", text_color=C["mu"])

    def rename(self):
        dlg = ctk.CTkInputDialog(text=f"Neuer Name für {self.ip}:", title="Umbenennen")
        v = dlg.get_input()
        if v is not None:
            self.app.post("/api/rename", {"ip": self.ip, "name": v.strip()}, ok="Name gespeichert")

    def remove(self):
        if messagebox.askyesno("Entfernen", f"{self.ip} nicht mehr überwachen?"):
            self.app.post("/api/remove", {"ip": self.ip}, ok="Gerät entfernt")


class LastRow(ctk.CTkFrame):
    def __init__(self, master, d):
        super().__init__(master, fg_color="transparent")
        self.grid_columnconfigure(1, weight=1)
        self.dot = PulseDot(self, "white", 18)
        self.dot.grid(row=0, column=0, rowspan=2, padx=(0, 8))
        self.n = label(self, "", 13, "bold", anchor="w")
        self.n.grid(row=0, column=1, sticky="w")
        self.a = label(self, "", 11, color=C["mu"], anchor="w")
        self.a.grid(row=1, column=1, sticky="w")
        self.cur = None

    def update(self, d):
        st = d.get("stat") or {}
        self.dot.set(d.get("status"))
        up, dn = d.get("status") == "EIN", d.get("status") == "AUS"
        on = "jetzt online" if up else (f"online {fmt_ts(st['on_ts'])} ({ago(st['on_ts'])})" if st.get("on_ts") else "noch nie online gesehen")
        off = "jetzt offline" if dn else (f"offline {fmt_ts(st['off_ts'])} ({ago(st['off_ts'])})" if st.get("off_ts") else "noch nie offline")
        dur_on = f" · Phase {fmt_dur(st.get('on_dur'))}" if st.get("on_dur") else ""
        dur_off = f" · Phase {fmt_dur(st.get('off_dur'))}" if st.get("off_dur") else ""
        t = (dev_name(d), f"{on}{dur_on}   |   {off}{dur_off}")
        if t != self.cur:
            self.cur = t
            self.n.configure(text=t[0])
            self.a.configure(text=t[1])


# ---------------------------------------------------------------- Seite: Uebersicht
class DashboardPage(Page):
    title, subtitle = "Übersicht", "Alles auf einen Blick"

    def build(self):
        self.banner = ctk.CTkFrame(self.body, fg_color=C["warnbg"], corner_radius=14, border_width=1, border_color="#F5D48A")
        self.banner_lbl = label(self.banner, "", 13, "bold", "#8A5A00", anchor="w")
        self.banner_lbl.pack(side="left", padx=16, pady=12)
        button(self.banner, "Alarm bestätigen", self.app.ack_alarms, "primary", width=150, height=32).pack(side="right", padx=12)
        self.hero = Hero(self.body, 200)
        self.hero.pack(fill="x", padx=4, pady=(0, 10))
        bar = ctk.CTkFrame(self.body, fg_color="transparent")
        bar.pack(fill="x", padx=4, pady=(0, 6))
        button(bar, "Netz scannen", lambda: self.app.go_scan(), "primary", width=150).pack(side="left", padx=(0, 8))
        button(bar, "Gerät hinzufügen", lambda: self.app.show("devices"), "soft", width=160).pack(side="left", padx=4)
        button(bar, "Mini-Fenster", self.app.open_mini, "ghost", width=130).pack(side="left", padx=4)
        button(bar, "Wohnung ansehen", lambda: self.app.show("wohn"), "soft", width=160).pack(side="left", padx=4)
        g = ctk.CTkFrame(self.body, fg_color="transparent")
        g.pack(fill="x", padx=0, pady=4)
        self.tiles = {}
        for i, (k, t, col) in enumerate((("on", "Online", C["ok"]), ("off", "Offline", C["bad"]), ("neu", "Neue Geräte", C["blue"]), ("verf", "Erreichbarkeit", C["blue2"]))):
            g.grid_columnconfigure(i, weight=1, uniform="t")
            tl = Tile(g, t, col)
            tl.grid(row=0, column=i, sticky="nsew", padx=4)
            self.tiles[k] = tl
        row = ctk.CTkFrame(self.body, fg_color="transparent")
        row.pack(fill="x", pady=4)
        row.grid_columnconfigure((0, 1), weight=1, uniform="r")
        tc = card(row)
        tc.grid(row=0, column=0, sticky="nsew", padx=4)
        top = ctk.CTkFrame(tc, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(16, 4))
        label(top, "Datenverkehr", 16, "bold").pack(side="left")
        self.tsrc = Seg(top, values=["Dieser PC", "Router"], command=lambda v: self.refresh(), width=170, height=28,
                                           selected_color=C["blue"], unselected_color=C["sky"], selected_hover_color=C["blue2"],
                                           unselected_hover_color=C["sky2"], text_color=C["ink"], font=font(12, "bold"))
        self.tsrc.set("Dieser PC")
        self.tsrc.pack(side="right")
        self.tr = {}
        for k, t, col in (("rx", "↓ Download", C["blue"]), ("tx", "↑ Upload", "#7C5CFF")):
            f = ctk.CTkFrame(tc, fg_color="transparent")
            f.pack(fill="x", padx=20, pady=4)
            label(f, t, 12, "bold", C["mu"], anchor="w").pack(fill="x")
            v = label(f, "–", 24, "bold", col, anchor="w")
            v.pack(fill="x")
            sp = Spark(f, 44, col)
            sp.pack(fill="x", pady=(2, 0))
            s = label(f, "", 11, color=C["mu"], anchor="w")
            s.pack(fill="x")
            self.tr[k] = (v, sp, s)
        self.tnote = label(tc, "", 11, color=C["mu"], anchor="w")
        self.tnote.pack(fill="x", padx=20, pady=(2, 6))
        sp_ = ctk.CTkFrame(tc, fg_color="transparent")
        sp_.pack(fill="x", padx=20, pady=(0, 14))
        label(sp_, "Geschwindigkeit ins Internet (Messung durch den Server)", 12, "bold", C["mu"], anchor="w").pack(fill="x")
        self.spd_dl, self.spd_ul = SigBar(sp_, width=200, height=10), SigBar(sp_, width=200, height=10)
        self.spd_t = label(sp_, "Noch nicht gemessen", 13, "bold", anchor="w")
        self.spd_t.pack(fill="x", pady=(4, 2))
        self.spd_dl.pack(anchor="w", pady=(2, 2))
        self.spd_ul.pack(anchor="w", pady=(0, 4))
        self.spd_b = button(sp_, "Geschwindigkeit messen", self.spd_start, "soft", height=32)
        self.spd_b.pack(fill="x")
        self._spd_run = False
        lc = card(row)
        lc.grid(row=0, column=1, sticky="nsew", padx=4)
        label(lc, "Zuletzt online / offline", 16, "bold", anchor="w").pack(fill="x", padx=20, pady=(16, 6))
        self.lastbox = ctk.CTkFrame(lc, fg_color="transparent")
        self.lastbox.pack(fill="both", expand=True, padx=20, pady=(0, 14))
        self.lastlist = RowList(self.lastbox, lambda p, d: LastRow(p, d), "Noch keine Geräte überwacht.", 7)
        dc = card(self.body)
        dc.pack(fill="x", pady=7, padx=4)
        label(dc, "Überwachte Geräte", 16, "bold", anchor="w").pack(fill="x", padx=20, pady=(16, 8))
        self.devbox = ctk.CTkFrame(dc, fg_color="transparent")
        self.devbox.pack(fill="x", padx=14, pady=(0, 14))
        self.devlist = RowList(self.devbox, lambda p, d: DevRow(p, d, self.app), "Noch keine Geräte. Unter „Geräte“ eintragen oder das Netz scannen und auswählen.")

    def spd_start(self):
        if self._spd_run:
            return
        self._spd_run = True
        self._spd_res = []
        self.spd_b.configure(text="Messung läuft …", state="disabled")

        def work():
            try:
                self.app.api.req("/api/speedtest", {}, timeout=8)
                for _ in range(60):
                    time.sleep(1.2)
                    r = self.app.api.req("/api/speedtest", timeout=8)
                    self._spd_res.append(r)
                    if r.get("state") != "laeuft":
                        break
            except Exception as e:
                self._spd_res.append({"state": "fehler", "fehler": str(e)})
            self._spd_res.append(None)                    # Ende
        threading.Thread(target=work, daemon=True).start()
        self.after(600, self.spd_poll)

    def spd_poll(self):
        done = False
        while self._spd_res:
            r = self._spd_res.pop(0)
            if r is None:
                done = True
            else:
                self.spd_show(r)
        if done:
            self._spd_run = False
            self.spd_b.configure(text="Geschwindigkeit messen", state="normal")
        else:
            self.after(600, self.spd_poll)

    def spd_show(self, r):
        m = lambda v: "–" if v is None else (f"{v:.0f}" if v >= 100 else f"{v:.1f}".replace(".", ",")) + " Mbit/s"
        import math
        fr = lambda v: None if v is None else min(1, math.log10(1 + v) / math.log10(1001))
        self.spd_dl.setfrac(fr(r.get("down")))
        self.spd_ul.setfrac(fr(r.get("up")))
        if r.get("state") == "fehler":
            self.spd_t.configure(text="Messung fehlgeschlagen: " + str(r.get("fehler", ""))[:70])
        else:
            ph = " – " + r["phase"] if r.get("state") == "laeuft" and r.get("phase") else ""
            self.spd_t.configure(text=f"↓ {m(r.get('down'))}   ↑ {m(r.get('up'))}   Ping {r['ping'] if r.get('ping') is not None else '–'} ms{ph}")

    def refresh(self):
        D = self.app.D
        st = D.get("state")
        if not st:
            return
        devs = st["devices"]
        up = sum(1 for d in devs if d["status"] == "EIN")
        dn = sum(1 for d in devs if d["status"] == "AUS")
        neu = sum(1 for x in D.get("neu", []) if x["neu"])
        verf = [d["verf"] for d in devs if d.get("verf") is not None]
        self.tiles["on"].set(up, "Geräte erreichbar")
        self.tiles["off"].set(dn, "ohne Antwort" if dn else "alles in Ordnung")
        self.tiles["neu"].set(neu, "warten auf Bestätigung" if neu else "keine neuen")
        self.tiles["verf"].set(f"{sum(verf) / len(verf):.1f} %" if verf else "–", "seit Programmstart")
        where = "diesem PC" if self.app.gui["mode"] == "lokal" else "dem NAS"
        if devs:
            self.hero.set("{n} von %d online" % len(devs), f"Prüfung alle {st['interval']} s von {where} aus · {dn} offline · {neu} neue Geräte", [(dev_name(d), d["status"]) for d in devs], up)
        else:
            self.hero.set("Noch keine Geräte", f"Prüfung läuft auf {where}. Scanne das Netz oder trage eine IP ein.", [], 0)
        al = len(self.app.alarms)
        if al:
            self.banner_lbl.configure(text=f"⚠  {al} Gerät{'e' if al > 1 else ''} mit hoher Priorität offline – der Alarmton wiederholt sich")
            if not self.banner.winfo_ismapped():
                self.banner.pack(fill="x", padx=4, pady=(0, 10), before=self.hero)
        else:
            self.banner.pack_forget()
        T = D.get("traffic") or {}
        key = "pc" if self.tsrc.get() == "Dieser PC" else "router"
        t = T.get(key) or {}
        for k in ("rx", "tx"):
            vals = t.get(k) or []
            v, sp, s = self.tr[k]
            v.configure(text=fmt_rate(vals[-1]) if vals else "–")
            sp.set(vals)
            s.configure(text=f"insgesamt {fmt_bytes(t.get('sum_' + k, 0))} seit Start")
        if key == "router":
            self.tnote.configure(text=("Router " + (T["router"].get("ip") or "?") + (" – Zähler wird gelesen" if t.get("ok") else " – keine Zähler (UPnP am Router einschalten, siehe Einstellungen)")))
        else:
            self.tnote.configure(text="Datenverkehr der Netzwerkkarte des Geräts, auf dem die Überwachung läuft")
        order = {"AUS": 0, "EIN": 1}
        self.lastlist.sync(sorted(devs, key=lambda d: (order.get(d["status"], 2), dev_name(d).lower()))[:6], lambda d: d["ip"])
        self.devlist.sync(sorted(devs, key=lambda d: (order.get(d["status"], 2), dev_name(d).lower())), lambda d: d["ip"])


# ---------------------------------------------------------------- Startseite (Tabelle mit Seitenfenster, weiss-blau)
COLS = (34, 190, 150, 84, 150, 130, 62)          # Punkt, Name, IP, Status, Online gegangen, Offline-Dauer, Info


def ip_key(ip):
    try:
        return tuple(int(x) for x in ip.split("."))
    except ValueError:
        return (999,)


class HomeRow(ctk.CTkFrame):
    """Eine Tabellenzeile je Geraet. Klick auf die Zeile oeffnet rechts das Seitenfenster mit allen Daten."""

    def __init__(self, master, d, page):
        super().__init__(master, fg_color="white", corner_radius=0, height=46)
        self.page, self.ip, self.c = page, d["ip"], {}
        self.blink, self.st, self.t0 = False, None, time.time() + (id(self) % 50) / 25.0
        self.pack_propagate(False)
        self.bar = ctk.CTkFrame(self, width=4, corner_radius=0, fg_color="white")
        self.bar.pack(side="left", fill="y")
        self.dot = PulseDot(self, "white")
        self.dot.pack(side="left", padx=(12, 8))
        self.name = label(self, "", 14, "bold", anchor="w", width=COLS[1])
        self.name.pack(side="left")
        self.ipl = label(self, "", 13, color=C["mu"], anchor="w", width=COLS[2])
        self.ipl.pack(side="left")
        self.chip = ctk.CTkButton(self, text="…", width=64, height=28, corner_radius=14, font=font(12, "bold"),
                                  fg_color="#EEF2F8", hover_color=C["sky2"], text_color=C["mu"], command=self.ack)
        self.chip.pack(side="left", padx=(0, 20))
        self.on = label(self, "", 13, anchor="w", width=COLS[4] - 6)
        self.on.pack(side="left")
        self.off = label(self, "", 13, "bold", anchor="w", width=COLS[5] - 6)
        self.off.pack(side="left")
        self.inf = label(self, "", 11, "bold", C["blue2"], anchor="e", width=COLS[6] - 16)
        self.inf.pack(side="left")
        label(self, "›", 18, "bold", C["blue"], width=20).pack(side="right", padx=(0, 10))
        for w in (self, self.name, self.ipl, self.on, self.off, self.inf):
            w.bind("<Button-1>", lambda e: self.select())
            try:
                w.configure(cursor="hand2")
            except Exception:
                pass
        line = ctk.CTkFrame(master, height=1, fg_color=C["line"])
        self._line = line
        K.ANIM.add(self._frame)

    def pack(self, **kw):
        kw.setdefault("pady", 0)
        super().pack(**kw)
        self._line.pack(fill="x")

    def pack_forget(self):
        super().pack_forget()
        self._line.pack_forget()

    def destroy(self):
        try:
            self._line.destroy()
        except Exception:
            pass
        super().destroy()

    def select(self):
        self.ack()
        self.page.select(self.ip)

    def ack(self):
        if self.blink:                                   # Anklicken = gesehen -> Blinken endet
            self.blink = False
            self.page.app.post("/api/ack", {"ip": self.ip})
            self._paint(1.0)

    def mark_selected(self, on):
        self.configure(fg_color=C["sky"] if on else "white")
        self.bar.configure(fg_color=C["blue"] if on else "white")

    def _paint(self, k):
        if self.st == "EIN":
            self.chip.configure(fg_color=mix(C["okbg"], C["ok"], 0.85 * (1 - k)), text_color=mix("#FFFFFF", C["ok"], k) if k < 0.5 and self.blink else C["ok"])
        elif self.st == "AUS":
            self.chip.configure(fg_color=mix(C["badbg"], C["bad"], 0.85 * (1 - k)), text_color=mix("#FFFFFF", C["bad"], k) if k < 0.5 and self.blink else C["bad"])

    def _frame(self, now):
        try:
            if not self.winfo_exists():
                return False
            if self.blink:
                self._paint(0.5 + 0.5 * math.sin((now - self.t0) * 6.0))
        except tk.TclError:
            return False

    def update(self, d):
        st = d.get("status")
        self.st = st
        self.dot.set(st)
        self.blink = bool(d.get("blink")) and st in ("EIN", "AUS")
        self._set("n", self.name, text=dev_name(d))
        self._set("i", self.ipl, text=d["ip"])
        self._set("c", self.chip, text=st if st in ("EIN", "AUS") else "…")
        stt = d.get("stat") or {}
        self._set("o", self.on, text=fmt_ts(stt.get("on_ts")) if stt.get("on_ts") else "–")
        if st == "AUS" and d.get("since"):
            off = fmt_dur(time.time() - d["since"])
        else:
            off = fmt_dur(stt.get("off_dur")) if stt.get("off_dur") else "–"
        self._set("f", self.off, text=off, text_color=C["bad"] if st == "AUS" else C["ink"])
        self._set("m", self.inf, text="● Info" if d.get("meldung") == "ja" else "")
        if not self.blink:
            self._paint(1.0)

    def _set(self, key, widget, **kw):
        if self.c.get(key) != kw:
            self.c[key] = kw
            widget.configure(**kw)


class SidePanel(ctk.CTkFrame):
    """Seitenfenster rechts: alle Daten zum gewaehlten Geraet."""

    def __init__(self, master, page):
        super().__init__(master, fg_color=C["sky"], corner_radius=16, border_width=1, border_color=C["line"], width=410)
        self.page, self.ip = page, None
        self.pack_propagate(False)
        head = ctk.CTkFrame(self, fg_color="transparent")
        head.pack(fill="x", padx=16, pady=(14, 0))
        self.dot = PulseDot(head, C["sky"])
        self.dot.pack(side="left", padx=(0, 8))
        self.title = label(head, "", 19, "bold", anchor="w")
        self.title.pack(side="left", fill="x", expand=True)
        ctk.CTkButton(head, text="✕", width=30, height=28, corner_radius=14, font=font(13, "bold"), fg_color="white",
                      hover_color=C["sky2"], text_color=C["blue2"], command=page.close_panel).pack(side="right", padx=(8, 0))
        self.chip = ctk.CTkLabel(head, text="", width=56, height=26, corner_radius=13, font=font(12, "bold"))
        self.chip.pack(side="right")
        self.sub = label(self, "", 12, color=C["mu"], anchor="w")
        self.sub.pack(fill="x", padx=16)
        btns = ctk.CTkFrame(self, fg_color="transparent")
        btns.pack(side="bottom", fill="x", padx=16, pady=10)
        self.infobtn = ctk.CTkButton(btns, text="Info aus", width=100, height=34, corner_radius=17, font=font(12, "bold"),
                                     fg_color="#EEF2F8", hover_color=C["sky2"], text_color=C["mu"], command=self.toggle_info)
        self.infobtn.pack(side="left")
        button(btns, "Alle Infos (Scan)", lambda: self.ip and page.app.show_info(self.ip), "primary", width=160, height=34).pack(side="right")
        grid = ctk.CTkFrame(self, fg_color="transparent")
        grid.pack(fill="x", padx=12, pady=(8, 0))
        grid.grid_columnconfigure((0, 1), weight=1, uniform="c")
        self.v = {}
        for i, (k, t) in enumerate((("on", "ONLINE GEGANGEN"), ("ondur", "ONLINE (DAUER)"), ("offdur", "OFFLINE-DAUER"), ("out", "AUSFÄLLE HEUTE"))):
            c = ctk.CTkFrame(grid, fg_color="white", corner_radius=11, border_width=1, border_color=C["line"])
            c.grid(row=i // 2, column=i % 2, sticky="ew", padx=4, pady=2)
            label(c, t, 10, "bold", C["mu"], anchor="w").pack(fill="x", padx=11, pady=(5, 0))
            self.v[k] = label(c, "–", 14, "bold", anchor="w")
            self.v[k].pack(fill="x", padx=11, pady=(0, 5))
        bx = ctk.CTkFrame(self, fg_color="white", corner_radius=11, border_width=1, border_color=C["line"])
        bx.pack(fill="x", padx=16, pady=(4, 0))
        self.bt = label(bx, "LETZTE PRÜFUNGEN", 10, "bold", C["mu"], anchor="w")
        self.bt.pack(fill="x", padx=11, pady=(7, 3))
        self.cv = tk.Canvas(bx, height=16, bg="white", highlightthickness=0)
        self.cv.pack(fill="x", padx=11, pady=(0, 9))
        kv = ctk.CTkFrame(self, fg_color="white", corner_radius=11, border_width=1, border_color=C["line"])
        kv.pack(fill="x", padx=16, pady=(8, 0))
        self.kv = {}
        for k, t in (("ms", "Antwortzeit"), ("verf", "Erreichbarkeit"), ("tot", "Gesamt online / offline"), ("mac", "MAC")):
            r = ctk.CTkFrame(kv, fg_color="transparent")
            r.pack(fill="x", padx=11, pady=2)
            label(r, t, 12, "bold", C["mu"], anchor="w").pack(side="left")
            self.kv[k] = label(r, "–", 12, "bold", anchor="e")
            self.kv[k].pack(side="right")
        ev = ctk.CTkFrame(self, fg_color="white", corner_radius=11, border_width=1, border_color=C["line"])
        ev.pack(fill="both", expand=True, padx=16, pady=(8, 0))
        label(ev, "LETZTE EREIGNISSE", 10, "bold", C["mu"], anchor="w").pack(fill="x", padx=11, pady=(7, 2))
        self.evbox = ctk.CTkFrame(ev, fg_color="transparent")
        self.evbox.pack(fill="both", expand=True, padx=11, pady=(0, 6))
        self.evl = []

    def toggle_info(self):
        if not self.ip:
            return
        on = self.infobtn.cget("text") == "Info an"
        self.page.app.post("/api/device", {"ip": self.ip, "meldung": "nein" if on else "ja"},
                           ok=("Info ausgeschaltet" if on else "Info eingeschaltet") + f" für {self.ip}")
        self._paint_info(not on)

    def _paint_info(self, on):
        self.infobtn.configure(text="Info an" if on else "Info aus", fg_color=C["blue"] if on else "#EEF2F8", text_color="white" if on else C["mu"])

    def show(self, d, log, neu):
        self.ip = d["ip"]
        st, stt = d.get("status"), d.get("stat") or {}
        self.dot.set(st)
        self.title.configure(text=dev_name(d))
        self.chip.configure(text=st or "…", fg_color={"EIN": C["okbg"], "AUS": C["badbg"]}.get(st, "#EEF2F8"),
                            text_color={"EIN": C["ok"], "AUS": C["bad"]}.get(st, C["mu"]))
        self.sub.configure(text=d["ip"] + (f"   ·   seit {fmt_dur(time.time() - d['since'])}" if d.get("since") and st else ""))
        self.v["on"].configure(text=fmt_ts(stt.get("on_ts")) if stt.get("on_ts") else "–")
        self.v["ondur"].configure(text=(d.get("dauer") if st == "EIN" else fmt_dur(stt.get("on_dur"))) or "–")
        self.v["offdur"].configure(text=fmt_dur(time.time() - d["since"]) if st == "AUS" and d.get("since") else fmt_dur(stt.get("off_dur")))
        mine = [r for r in log if r[1] == d["ip"] and r[3] in ("AUS", "EIN")]
        today = time.strftime("%d.%m.")
        self.v["out"].configure(text=str(sum(1 for r in mine if r[3] == "AUS" and today in r[0])))
        self.kv["ms"].configure(text=f"{d['ms']:.0f} ms" if d.get("ms") else "–")
        self.kv["verf"].configure(text=f"{d['verf']} %" if d.get("verf") is not None else "–")
        self.kv["tot"].configure(text=f"{fmt_dur(stt.get('tot_on'))}  /  {fmt_dur(stt.get('tot_off'))}")
        mac = next((x.get("mac") for x in neu if x.get("ip") == d["ip"] and x.get("mac")), "")
        self.kv["mac"].configure(text=mac or "–")
        self._paint_info(d.get("meldung") == "ja")
        self._bar(d.get("hist") or [])
        for w in self.evl:
            w.destroy()
        self.evl = []
        for r in mine[:3]:
            row = ctk.CTkFrame(self.evbox, fg_color="transparent")
            row.pack(fill="x", pady=1)
            ctk.CTkFrame(row, width=8, height=8, corner_radius=4, fg_color=C["bad"] if r[3] == "AUS" else C["ok"]).pack(side="left", padx=(0, 8))
            label(row, r[0], 11, color=C["mu"], anchor="w", width=104).pack(side="left")
            label(row, "ging offline" if r[3] == "AUS" else "ging online", 12, "bold", anchor="w").pack(side="left")
            self.evl.append(row)
        if not mine:
            e = label(self.evbox, "Noch keine Ereignisse", 12, color=C["mu"], anchor="w")
            e.pack(fill="x")
            self.evl.append(e)

    def _bar(self, hist):
        cv = self.cv
        cv.delete("all")
        w = max(cv.winfo_width(), 300)
        n = max(len(hist), 1)
        for i, ms in enumerate(hist):
            x0, x1 = i * w / n, (i + 1) * w / n - 2
            cv.create_rectangle(x0, 0, x1, 16, fill=C["ok"] if ms else C["bad"], outline="")
        if not hist:
            cv.create_rectangle(0, 0, w, 16, fill=C["line"], outline="")


class HomePage(ctk.CTkFrame):
    """Startseite: Tabelle der Geraete (sortierbar), rechts das Seitenfenster, unten Funk/Bluetooth und neue Geraete."""

    SORTS = ("Status", "Name", "IP", "Dauer")

    def __init__(self, master, app):
        super().__init__(master, fg_color="transparent")
        self.app, self.sort, self.sel, self.t0 = app, "Status", None, time.time()
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(2, weight=1)
        self.banner = ctk.CTkFrame(self, fg_color=C["warnbg"], corner_radius=14, border_width=1, border_color="#F5D48A")
        self.banner_lbl = label(self.banner, "", 13, "bold", "#8A5A00", anchor="w")
        self.banner_lbl.pack(side="left", padx=16, pady=10)
        button(self.banner, "Alarm bestätigen", app.ack_alarms, "primary", width=150, height=30).pack(side="right", padx=12)
        mid = ctk.CTkFrame(self, fg_color="transparent")
        mid.grid(row=2, column=0, sticky="nsew")
        mid.grid_columnconfigure(0, weight=1)
        mid.grid_rowconfigure(0, weight=1)
        left = ctk.CTkFrame(mid, fg_color="white", corner_radius=16, border_width=1, border_color=C["line"])
        left.grid(row=0, column=0, sticky="nsew", padx=(6, 8))
        head = ctk.CTkFrame(left, fg_color=C["sky"], corner_radius=10, height=36)
        head.pack(fill="x", padx=10, pady=(10, 0))
        head.pack_propagate(False)
        ctk.CTkFrame(head, width=26, height=1, fg_color="transparent").pack(side="left")
        for t, w in (("Name", COLS[1]), ("IP", COLS[2]), ("Status", COLS[3]), ("Online gegangen", COLS[4]), ("Offline-Dauer", COLS[5])):
            label(head, t, 12, "bold", C["blue2"], anchor="w", width=w).pack(side="left", padx=(0, 0))
        bar = ctk.CTkFrame(left, fg_color="transparent")
        bar.pack(fill="x", padx=14, pady=(6, 2))
        label(bar, "Sortieren nach:", 12, "bold", C["mu"]).pack(side="left", padx=(0, 8))
        self.sbtn = {}
        for s in self.SORTS:
            b = ctk.CTkButton(bar, text=s, width=70, height=28, corner_radius=14, font=font(12, "bold"), command=lambda s=s: self.set_sort(s))
            b.pack(side="left", padx=3)
            self.sbtn[s] = b
        self.scroll = ctk.CTkScrollableFrame(left, fg_color="transparent", corner_radius=0,
                                             scrollbar_button_color=C["sky2"], scrollbar_button_hover_color=C["blue"])
        self.scroll.pack(fill="both", expand=True, padx=(6, 2), pady=(0, 8))
        self.list = RowList(self.scroll, lambda p, d: HomeRow(p, d, self), "Noch keine Geräte. Über das Menü „Geräte verwalten“ eintragen oder das Netz scannen.", 0)
        self.panel = SidePanel(mid, self)
        self.panel.grid(row=0, column=1, sticky="ns", padx=(0, 6))
        self.panel.grid_remove()
        # Funk / Bluetooth - Streifen
        self.funk = ctk.CTkFrame(self, fg_color=C["sky"], corner_radius=16, border_width=1, border_color=C["line"])
        self.funk.grid(row=3, column=0, sticky="ew", padx=6, pady=(8, 0))
        fh = ctk.CTkFrame(self.funk, fg_color="transparent")
        fh.pack(fill="x", padx=14, pady=(8, 2))
        label(fh, "Funk- & Bluetooth-Überwachung", 13, "bold", C["blue2"]).pack(side="left")
        label(fh, "nach Signalstärke", 11, color=C["mu"]).pack(side="right")
        self.fstrip = ctk.CTkFrame(self.funk, fg_color="transparent")
        self.fstrip.pack(fill="x", padx=10, pady=(0, 8))
        self.fcards = []
        # Info-Feld unten: neue Geraete gefunden?
        self.neu = ctk.CTkFrame(self, fg_color="white", corner_radius=18, border_width=1, border_color=C["line"])
        self.neu.grid(row=4, column=0, sticky="ew", padx=6, pady=(8, 4))
        self.neu.grid_columnconfigure(1, weight=1)
        self.nbadge = ctk.CTkLabel(self.neu, text="✓", width=36, height=36, corner_radius=18, font=font(16, "bold"),
                                   fg_color=C["okbg"], text_color=C["ok"])
        self.nbadge.grid(row=0, column=0, rowspan=2, padx=(14, 10), pady=8)
        self.nt = label(self.neu, "Keine neuen Geräte gefunden", 14, "bold", anchor="w")
        self.nt.grid(row=0, column=1, sticky="sw", pady=(8, 0))
        self.ns = label(self.neu, "Das Netz wird automatisch durchsucht.", 12, color=C["mu"], anchor="w")
        self.ns.grid(row=1, column=1, sticky="nw", pady=(0, 8))
        self.nbtn = button(self.neu, "Ansehen", lambda: app.show("neu"), "primary", width=110, height=34)
        self.nbtn.grid(row=0, column=2, rowspan=2, padx=14)
        self.nbtn.grid_remove()
        self.n_new = 0
        K.ANIM.add(self._pulse)
        self.set_sort("Status")

    def _pulse(self, now):
        try:
            if not self.winfo_exists():
                return False
            if self.n_new and self.winfo_ismapped():
                k = 0.5 + 0.5 * math.sin((now - self.t0) * 5.0)
                self.nbadge.configure(fg_color=mix("#FFFFFF", C["blue"], 0.25 + 0.75 * k), text_color="white")
        except tk.TclError:
            return False

    def set_sort(self, s):
        self.sort = s
        for k, b in self.sbtn.items():
            on = k == s
            b.configure(fg_color=C["blue"] if on else C["sky"], hover_color=C["blue2"] if on else C["sky2"], text_color="white" if on else C["blue2"])
        self.refresh()

    def select(self, ip):
        self.sel = None if ip == self.sel else ip       # nochmal klicken = Seitenfenster zu
        self.refresh()

    def close_panel(self):
        self.sel = None
        self.refresh()

    def _sorted(self, devs):
        order = {"AUS": 0, "EIN": 1}
        if self.sort == "Name":
            return sorted(devs, key=lambda d: dev_name(d).lower())
        if self.sort == "IP":
            return sorted(devs, key=lambda d: ip_key(d["ip"]))
        if self.sort == "Dauer":
            return sorted(devs, key=lambda d: d.get("since") or 0)
        return sorted(devs, key=lambda d: (not d.get("blink"), order.get(d["status"], 2), dev_name(d).lower()))

    def refresh(self):
        D = self.app.D
        st = D.get("state")
        if not st:
            return
        devs = st["devices"]
        self.app.cnt_up.configure(text=f"{sum(1 for d in devs if d['status'] == 'EIN')} EIN")
        self.app.cnt_dn.configure(text=f"{sum(1 for d in devs if d['status'] == 'AUS')} AUS")
        self.list.sync(self._sorted(devs), lambda d: d["ip"])
        if self.sel and not any(d["ip"] == self.sel for d in devs):
            self.sel = None
        for ip, r in self.list.rows.items():
            r.mark_selected(ip == self.sel)
        cur = next((d for d in devs if d["ip"] == self.sel), None)
        if cur:
            self.panel.grid()
            self.panel.show(cur, st.get("log") or [], D.get("neu") or [])
        else:
            self.panel.grid_remove()
        al = len(self.app.alarms)
        if al:
            self.banner_lbl.configure(text=f"⚠  {al} Gerät{'e' if al > 1 else ''} mit hoher Priorität offline – der Alarmton wiederholt sich")
            self.banner.grid(row=1, column=0, sticky="ew", padx=6, pady=(0, 6))
        else:
            self.banner.grid_forget()
        self._funk()
        new = [x for x in D.get("neu", []) if x["neu"]]
        self.n_new = len(new)
        if new:
            self.nt.configure(text=f"{len(new)} neue{'s' if len(new) == 1 else ''} Gerät{'' if len(new) == 1 else 'e'} gefunden")
            self.ns.configure(text=", ".join((x.get("name") or x["ip"]) for x in new[:3]) + (" …" if len(new) > 3 else ""))
            self.nbtn.grid()
            self.neu.configure(border_color=C["blue"])
            self.nbadge.configure(text="!")
        else:
            self.nt.configure(text="Keine neuen Geräte gefunden")
            self.ns.configure(text="Das Netz wird automatisch durchsucht.")
            self.nbadge.configure(text="✓", fg_color=C["okbg"], text_color=C["ok"])
            self.nbtn.grid_remove()
            self.neu.configure(border_color=C["line"])

    def _funk(self):
        F = self.app.D.get("funk") or {}
        devs = [x for x in (F.get("dev") or []) if x.get("in_range") or x.get("watch")][:4] or (F.get("dev") or [])[:4]
        sig = tuple((x["key"], x.get("rssi"), x.get("in_range"), x.get("anzeige")) for x in devs)
        if sig == getattr(self, "_fsig", None):
            return
        self._fsig = sig
        for w in self.fcards:
            w.destroy()
        self.fcards = []
        for x in devs:
            c = ctk.CTkFrame(self.fstrip, fg_color="white", corner_radius=12, border_width=1, border_color=C["line"])
            c.pack(side="left", fill="x", expand=True, padx=4)
            label(c, x.get("anzeige") or x["key"], 12, "bold", anchor="w").pack(fill="x", padx=10, pady=(6, 0))
            rng = x.get("in_range")
            txt = ("WLAN" if x.get("typ") == "wlan" else "Bluetooth") + " · " + (f"{x['rssi']} dBm" if rng and x.get("rssi") is not None else "außer Reichweite")
            label(c, txt, 11, "bold", C["blue2"] if rng else C["mu"], anchor="w").pack(fill="x", padx=10, pady=(0, 6))
            self.fcards.append(c)
        if not devs:
            e = label(self.fstrip, "Noch keine Funk-/Bluetooth-Geräte gefunden (Menü → Funk-Umgebung).", 12, color=C["mu"], anchor="w")
            e.pack(fill="x", padx=10)
            self.fcards.append(e)


# ---------------------------------------------------------------- Seite: Geraete (Auswahl + Scan auf Knopfdruck)
class DevicesPage(Page):
    title, subtitle = "Geräte", "Nur die gewählten Geräte werden überwacht – die Adressliste erscheint erst nach einem Scan"

    def build(self):
        self.scan, self.sel, self.filter = None, set(), "Belegt"
        c = self.section("Gerät eintragen", "Eine IP, mehrere (durch Komma getrennt), ein Bereich wie 192.168.178.10-30 oder ein Netz wie 192.168.178.0/28.")
        r = c.inner
        r.grid_columnconfigure(0, weight=1)
        self.entry = ctk.CTkEntry(r, placeholder_text="z. B. 192.168.178.20", height=42, corner_radius=12, border_color=C["line"], fg_color="#FAFCFF", font=font(14))
        self.entry.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.entry.bind("<Return>", lambda e: self.add())
        button(r, "Hinzufügen", self.add, "primary", width=130, height=42).grid(row=0, column=1)
        c = self.section("Netz durchsuchen", "Sucht alle Adressen von .1 bis .254. Danach siehst du nur die belegten Adressen und wählst aus, was überwacht werden soll.")
        r = c.inner
        r.grid_columnconfigure(0, weight=1)
        self.prefix = ctk.CTkEntry(r, placeholder_text="Netz, z. B. 192.168.178  (leer = automatisch das Netz des Routers)", height=42, corner_radius=12,
                                   border_color=C["line"], fg_color="#FAFCFF", font=font(13))
        self.prefix.grid(row=0, column=0, sticky="ew", padx=(0, 10))
        self.prefix.bind("<Return>", lambda e: self.start_scan())
        self.scan_btn = button(r, "Netz scannen", self.start_scan, "primary", width=150, height=42)
        self.scan_btn.grid(row=0, column=1)
        self.prog = ctk.CTkProgressBar(r, mode="indeterminate", height=6, progress_color=C["blue"], fg_color=C["sky"])
        self.prog_lbl = label(r, "", 12, color=C["mu"], anchor="w")
        self.res = card(self.body)
        top = ctk.CTkFrame(self.res, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(16, 6))
        self.res_title = label(top, "Scan-Ergebnis", 16, "bold")
        self.res_title.pack(side="left")
        button(top, "Ergebnis ausblenden", self.hide_scan, "ghost", width=160, height=32).pack(side="right")
        self.flt = Seg(top, values=["Belegt", "Alle", "Frei"], command=self.set_filter, width=220, height=30, selected_color=C["blue"],
                                          unselected_color=C["sky"], selected_hover_color=C["blue2"], unselected_hover_color=C["sky2"], text_color=C["ink"], font=font(12, "bold"))
        self.flt.set("Belegt")
        self.flt.pack(side="right", padx=12)
        act = ctk.CTkFrame(self.res, fg_color="transparent")
        act.pack(fill="x", padx=20, pady=(2, 8))
        button(act, "Alle belegten wählen", self.sel_all, "soft", width=170, height=34).pack(side="left", padx=(0, 8))
        button(act, "Auswahl leeren", self.sel_clear, "ghost", width=140, height=34).pack(side="left")
        self.go = button(act, "Auswahl überwachen", self.watch, "primary", width=200, height=38)
        self.go.pack(side="right")
        self.ipgrid = IPGrid(self.res, self.toggle)
        self.ipgrid.pack(fill="x", padx=20, pady=(4, 6))
        label(self.res, ".0 (Netzadresse) und .255 (Rundruf) sind reserviert. „Belegt“ = antwortet auf Ping oder steht in der ARP-Tabelle, auch wenn Ping gesperrt ist.",
              11, color=C["mu"], anchor="w", wraplength=820, justify="left").pack(fill="x", padx=20, pady=(0, 14))
        c = self.section("Überwachte Geräte")
        self.mon_card = c
        self.mon_title = c.top.winfo_children()[0]
        self.monlist = RowList(c.inner, lambda p, d: DevRow(p, d, self.app, manage=True), "Noch keine Geräte ausgewählt.")

    def add(self):
        t = self.entry.get().strip()
        if t:
            self.app.post("/api/add", {"ip": t}, ok="Eingetragen", after=lambda: self.entry.delete(0, "end"))

    def start_scan(self):
        self.scan_btn.configure(state="disabled", text="Scan läuft …")
        self.prog.grid(row=1, column=0, columnspan=2, sticky="ew", pady=(10, 2))
        self.prog_lbl.grid(row=2, column=0, columnspan=2, sticky="w")
        self.prog_lbl.configure(text="Alle 254 Adressen werden angefragt, das dauert etwa 5 bis 15 Sekunden …")
        self.prog.start()
        pre = self.prefix.get().strip()
        self.app.bg(lambda: self.app.api.req("/api/range?prefix=" + urllib.request.quote(pre), timeout=180), self.got_scan)

    def got_scan(self, r):
        self.prog.stop()
        self.prog.grid_forget()
        self.prog_lbl.grid_forget()
        self.scan_btn.configure(state="normal", text="Netz scannen")
        if isinstance(r, Exception):
            self.app.toast(f"Scan fehlgeschlagen: {r}", True)
            return
        self.scan, self.sel = r, set()
        self.flt.set("Belegt")
        self.filter = "Belegt"
        if not self.res.winfo_ismapped():
            self.res.pack(fill="x", pady=7, padx=4, before=self.mon_card)
        self.render_scan()

    def hide_scan(self):
        self.scan = None
        self.res.pack_forget()

    def set_filter(self, v):
        self.filter = v
        self.render_scan()

    def render_scan(self):
        if not self.scan:
            return
        mon = {d["ip"] for d in (self.app.D.get("state") or {}).get("devices", [])}
        cells = []
        for h in self.scan["hosts"]:
            if self.filter == "Belegt" and not h["belegt"]:
                continue
            if self.filter == "Frei" and h["belegt"]:
                continue
            cells.append({**h, "ueberwacht": h["ip"] in mon})
        self.ipgrid.set(cells, self.sel)
        n = len(self.sel)
        self.go.configure(text=f"Auswahl überwachen ({n})" if n else "Auswahl überwachen", state="normal" if n else "disabled")
        self.res_title.configure(text=f"Scan-Ergebnis  ·  {self.scan['prefix']}.x  ·  {self.scan['belegt']} von 254 belegt  ·  {self.scan['zeit'][11:]}")

    def toggle(self, ip):
        self.sel.symmetric_difference_update({ip})
        self.render_scan()

    def sel_all(self):
        if self.scan:
            mon = {d["ip"] for d in self.app.D["state"]["devices"]}
            self.sel |= {h["ip"] for h in self.scan["hosts"] if h["belegt"] and h["ip"] not in mon}
            self.render_scan()

    def sel_clear(self):
        self.sel = set()
        self.render_scan()

    def watch(self):
        items = []
        for ip in sorted(self.sel, key=lambda x: int(x.rsplit(".", 1)[1])):
            h = next((x for x in self.scan["hosts"] if x["ip"] == ip), {})
            items.append({"ip": ip, "name": h.get("name", "")})
        n = len(items)
        self.sel = set()
        self.app.post("/api/add", {"items": items}, ok=f"{n} Gerät{'e werden' if n != 1 else ' wird'} überwacht", after=self.render_scan)

    def refresh(self):
        st = self.app.D.get("state")
        if not st:
            return
        self.mon_title.configure(text=f"Überwachte Geräte ({len(st['devices'])})")
        self.monlist.sync(st["devices"], lambda d: d["ip"])
        if self.scan:
            self.render_scan()


def seg(master, values, command, width=260, **kw):
    b = Seg(master, values, command, width=width, height=32, selected_color=C["blue"], unselected_color=C["sky"],
            selected_hover_color=C["blue2"], unselected_hover_color=C["sky2"], text_color=C["ink"], font=font(12, "bold"),
            corner_radius=10, border_width=3, **kw)
    b.set(values[0])
    return b


def optmenu(master, values, command=None, width=200):
    return ctk.CTkOptionMenu(master, values=values, command=command, width=width, height=32, corner_radius=10, fg_color=C["sky"], button_color=C["blue"],
                             button_hover_color=C["blue2"], text_color=C["ink"], font=font(12), dropdown_font=font(12),
                             dropdown_fg_color="white", dropdown_hover_color=C["sky"], dropdown_text_color=C["ink"])


def entry(master, placeholder="", width=200, **kw):
    return ctk.CTkEntry(master, placeholder_text=placeholder, width=width, height=38, corner_radius=10, border_color=C["line"], fg_color="#FAFCFF", font=font(13), **kw)


# ---------------------------------------------------------------- Seite: Verlauf
class HistoryPage(Page):
    title, subtitle = "Verlauf", "Erreichbarkeit, Antwortzeit und Datenverkehr über die Zeit"
    RNG = {"Minuten": "m", "Stunden": "h", "Tag": "d", "Woche": "w"}

    def build(self):
        self.busy, self.last, self.devmap, self.key = False, 0, {"Alle Geräte": "all"}, None
        bar = ctk.CTkFrame(self.body, fg_color="transparent")
        bar.pack(fill="x", padx=4, pady=(0, 8))
        self.dev = optmenu(bar, ["Alle Geräte"], lambda v: self.load(True), 230)
        self.dev.pack(side="left", padx=(0, 10))
        self.rng = seg(bar, list(self.RNG), lambda v: self.load(True), 330)
        self.rng.pack(side="left", padx=4)
        self.src = seg(bar, ["Dieser PC", "Router"], lambda v: self.load(True), 190)
        self.src.pack(side="right")
        label(bar, "Datenverkehr von:", 12, color=C["mu"]).pack(side="right", padx=8)
        g = ctk.CTkFrame(self.body, fg_color="transparent")
        g.pack(fill="x")
        g.grid_columnconfigure((0, 1), weight=1, uniform="c")
        self.ch = {}
        for i, (k, t, kind, col, fmt, ymax) in enumerate((
                ("avail", "Erreichbarkeit", "bar", C["ok"], lambda v: f"{v:.0f} %", 100),
                ("ms", "Antwortzeit", "line", C["blue"], lambda v: f"{round(v, 1):g} ms", None),
                ("rx", "Download", "bar", C["blue"], fmt_rate, None),
                ("tx", "Upload", "bar", "#7C5CFF", fmt_rate, None))):
            c = card(g)
            c.grid(row=i // 2, column=i % 2, sticky="nsew", padx=4, pady=5)
            label(c, t, 15, "bold", anchor="w").pack(fill="x", padx=18, pady=(14, 0))
            ch = Chart(c, 200, col, kind, fmt, ymax)
            ch.pack(fill="x", padx=12, pady=(4, 12))
            self.ch[k] = ch

    def refresh(self):
        st = self.app.D.get("state")
        if st:
            names = {"Alle Geräte": "all"}
            for d in st["devices"]:
                names[f"{dev_name(d)}  ({d['ip']})"] = d["ip"]
            if names != self.devmap:
                self.devmap = names
                self.dev.configure(values=list(names))
                if self.dev.get() not in names:
                    self.dev.set("Alle Geräte")
        self.load()

    def load(self, force=False):
        if self.busy or (not force and time.time() - self.last < 8):
            return
        self.busy = True
        r, dev = self.RNG[self.rng.get()], self.devmap.get(self.dev.get(), "all")
        self.app.bg(lambda: self.app.api.req(f"/api/chart?range={r}&dev={dev}"), self.got)

    def got(self, j):
        self.busy, self.last = False, time.time()
        if isinstance(j, Exception):
            return
        src = "pc" if self.src.get() == "Dieser PC" else "router"
        self.ch["avail"].set(j["labels"], j["avail"])
        self.ch["ms"].set(j["labels"], j["ms"])
        self.ch["rx"].set(j["labels"], j.get(src + "_rx", []))
        self.ch["tx"].set(j["labels"], j.get(src + "_tx", []))


# ---------------------------------------------------------------- Seite: Protokoll
class LogPage(Page):
    title, subtitle = "Protokoll", "Jedes Online/Offline-Ereignis – Doppelklick auf eine Zeile öffnet die Geräte-Infos"

    def build(self):
        self.rows, self.shown_key, self.last = [], None, 0
        bar = ctk.CTkFrame(self.body, fg_color="transparent")
        bar.pack(fill="x", padx=4, pady=(0, 8))
        self.dev = optmenu(bar, ["Alle Geräte"], lambda v: self.render(), 220)
        self.dev.pack(side="left", padx=(0, 8))
        self.ev = seg(bar, ["Alle", "EIN", "AUS", "NEU"], lambda v: self.render(), 250)
        self.ev.pack(side="left", padx=4)
        self.q = entry(bar, "Suchen …", 200)
        self.q.pack(side="left", padx=8)
        self.q.bind("<KeyRelease>", lambda e: self.render())
        button(bar, "Leeren", self.clear, "danger", width=80, height=34).pack(side="right", padx=(6, 0))
        button(bar, "Als CSV speichern", self.export, "soft", width=150, height=34).pack(side="right", padx=4)
        c = card(self.body)
        c.pack(fill="x", padx=4, pady=4)
        s = ttk.Style()
        s.theme_use("clam")
        s.configure("Treeview", background="white", fieldbackground="white", foreground=C["ink"], rowheight=31, borderwidth=0, font=(K.FONT, 10))
        s.configure("Treeview.Heading", background=C["sky"], foreground=C["blue2"], font=(K.FONT, 10, "bold"), relief="flat", padding=8)
        s.map("Treeview", background=[("selected", C["sky2"])], foreground=[("selected", C["ink"])])
        s.map("Treeview.Heading", background=[("active", C["sky2"])])
        cols = ("zeit", "ereignis", "name", "ip", "hinweis")
        self.tree = ttk.Treeview(c, columns=cols, show="headings", height=17)
        for k, t, w in (("zeit", "Zeit", 150), ("ereignis", "Ereignis", 80), ("name", "Gerät", 200), ("ip", "IP-Adresse", 130), ("hinweis", "Hinweis", 300)):
            self.tree.heading(k, text=t)
            self.tree.column(k, width=w, anchor="w", stretch=(k == "hinweis"))
        self.tree.tag_configure("EIN", foreground=C["ok"])
        self.tree.tag_configure("AUS", foreground=C["bad"])
        self.tree.tag_configure("NEU", foreground=C["blue"])
        self.tree.tag_configure("odd", background="#F8FAFE")
        sb = ctk.CTkScrollbar(c, command=self.tree.yview, button_color=C["sky2"], button_hover_color=C["blue"])
        self.tree.configure(yscrollcommand=sb.set)
        sb.pack(side="right", fill="y", pady=10, padx=(0, 8))
        self.tree.pack(fill="both", expand=True, padx=(12, 0), pady=10)
        self.tree.bind("<Double-1>", self.dbl)
        self.cnt = label(self.body, "", 12, color=C["mu"], anchor="w")
        self.cnt.pack(fill="x", padx=8)

    def dbl(self, e):
        it = self.tree.focus()
        if it:
            self.app.show_info(self.tree.item(it, "values")[3])

    def refresh(self):
        if time.time() - self.last < 4:
            return
        self.last = time.time()
        self.app.bg(lambda: self.app.api.req("/api/log")["log"], self.got)

    def got(self, rows):
        if isinstance(rows, Exception):
            return
        key = (len(rows), rows[0] if rows else None)
        if key != self.shown_key:
            self.rows, self.shown_key = rows, key
            names = sorted({f"{r[2] or r[1]}  ({r[1]})" for r in rows})
            self.dev.configure(values=["Alle Geräte"] + names)
            self.render()

    def render(self):
        dv, ev, q = self.dev.get(), self.ev.get(), self.q.get().strip().lower()
        out = []
        for r in self.rows:
            if dv != "Alle Geräte" and f"{r[2] or r[1]}  ({r[1]})" != dv:
                continue
            if ev != "Alle" and r[3] != ev:
                continue
            if q and q not in " ".join(r).lower():
                continue
            out.append(r)
            if len(out) >= 1500:
                break
        self.tree.delete(*self.tree.get_children())
        for i, r in enumerate(out):
            self.tree.insert("", "end", values=(r[0], r[3], r[2] or "(ohne Namen)", r[1], r[4]), tags=(r[3], "odd" if i % 2 else ""))
        self.cnt.configure(text=f"{len(out)} Einträge angezeigt (von {len(self.rows)})")

    def export(self):
        fn = filedialog.asksaveasfilename(defaultextension=".csv", initialfile="ip-monitor-protokoll.csv", filetypes=[("CSV", "*.csv")])
        if fn:
            self.app.bg(lambda: self.app.api.req("/api/log.csv", raw=True), lambda b: (open(fn, "wb").write(b), self.app.toast("Protokoll gespeichert")) if not isinstance(b, Exception) else self.app.toast("Speichern fehlgeschlagen", True))

    def clear(self):
        if messagebox.askyesno("Protokoll leeren", "Das ganze Protokoll wirklich löschen?"):
            self.app.post("/api/clearlog", {}, ok="Protokoll geleert", after=lambda: (setattr(self, "last", 0), setattr(self, "shown_key", None)))


# ---------------------------------------------------------------- Seite: Neue Geraete
class NeuRow(ctk.CTkFrame):
    def __init__(self, master, d, app):
        super().__init__(master, fg_color="white", corner_radius=14, border_width=1, border_color=C["line"])
        self.app, self.d, self.cur = app, d, None
        self.grid_columnconfigure(1, weight=1)
        self.bd = badge(self, "NEU", "white", C["blue"], 11)
        self.bd.grid(row=0, column=0, rowspan=2, padx=(16, 10), pady=12)
        self.n = label(self, "", 14, "bold", anchor="w")
        self.n.grid(row=0, column=1, sticky="sw", pady=(9, 0))
        self.s = label(self, "", 11, color=C["mu"], anchor="w")
        self.s.grid(row=1, column=1, sticky="nw", pady=(0, 9))
        self.when = label(self, "", 12, color=C["mu"])
        self.when.grid(row=0, column=2, rowspan=2, padx=10)
        self.w = button(self, "Überwachen", lambda: app.post("/api/add", {"ip": self.d["ip"], "name": self.d["name"]}, ok="Wird überwacht"), "soft", width=110, height=32)
        self.w.grid(row=0, column=3, rowspan=2, padx=4)
        self.tag = badge(self, "überwacht", C["ok"], C["okbg"])
        self.g = button(self, "Gesehen", lambda: app.post("/api/neu/ack", {"key": self.d["key"]}, ok="Bestätigt"), "primary", width=90, height=32)
        self.g.grid(row=0, column=4, rowspan=2, padx=(4, 14))
        self.bind("<Button-1>", lambda e: app.show_info(self.d["ip"]))

    def update(self, d):
        self.d = d
        t = (d["name"], d["ip"], d["mac"], d["neu"], d["ueberwacht"], d["erst"], d["zeit"])
        if t == self.cur:
            return
        self.cur = t
        self.n.configure(text=d["name"] or "(ohne Namen)")
        self.s.configure(text=d["ip"] + ("  ·  " + d["mac"] if d["mac"] else ""))
        self.bd.configure(text="NEU" if d["neu"] else "bekannt", fg_color=C["blue"] if d["neu"] else "#E3EAF5", text_color="white" if d["neu"] else C["mu"])
        self.when.configure(text="beim Erstscan" if d["erst"] else "entdeckt " + d["zeit"][:16])
        if d["ueberwacht"]:
            self.w.grid_forget()
            self.tag.grid(row=0, column=3, rowspan=2, padx=4)
        else:
            self.tag.grid_forget()
            self.w.grid(row=0, column=3, rowspan=2, padx=4)
        if d["neu"]:
            self.g.grid(row=0, column=4, rowspan=2, padx=(4, 14))
        else:
            self.g.grid_forget()


class NeuPage(Page):
    title, subtitle = "Neue Geräte", "Alles, was nach dem ersten Scan im Netz auftaucht, bleibt hier, bis du es bestätigst"

    def build(self):
        bar = ctk.CTkFrame(self.body, fg_color="transparent")
        bar.pack(fill="x", padx=4, pady=(0, 8))
        self.f = seg(bar, ["Neu", "Alle erkannten"], lambda v: self.refresh(), 250)
        self.f.pack(side="left")
        button(bar, "Alle bestätigen", lambda: self.app.post("/api/neu/ack", {"all": True}, ok="Alle bestätigt"), "soft", width=140, height=34).pack(side="right", padx=4)
        button(bar, "Jetzt suchen", lambda: self.app.post("/api/discover", {}, ok="Suche gestartet"), "primary", width=130, height=34).pack(side="right", padx=4)
        label(self.body, "Das Programm sucht automatisch alle paar Minuten im Netz. Der erste Scan zählt als Basis.", 12, color=C["mu"], anchor="w").pack(fill="x", padx=8, pady=(0, 6))
        self.box = ctk.CTkFrame(self.body, fg_color="transparent")
        self.box.pack(fill="x", padx=4)
        self.lst = RowList(self.box, lambda p, d: NeuRow(p, d, self.app), "Keine neuen Geräte. Sobald ein neues Gerät ins Netz kommt, erscheint es hier.")

    def refresh(self):
        items = self.app.D.get("neu", [])
        if self.f.get() == "Neu":
            items = [x for x in items if x["neu"]]
        self.lst.empty.configure(text="Keine neuen Geräte. Sobald ein neues Gerät ins Netz kommt, erscheint es hier." if self.f.get() == "Neu" else "Noch nichts erkannt.")
        self.lst.sync(items, lambda x: x["key"])


# ---------------------------------------------------------------- Seite: Funk-Umgebung (WLAN + Bluetooth)
class SigBar(tk.Canvas):
    """Reichweiten-Leiste wie der Verlaufsbalken: 12 Segmente, links rot (weit weg) über gelb bis grün (nah)."""
    N = 12

    @staticmethod
    def farbe(i, n=12):
        a, b, c = (229, 72, 77), (245, 184, 0), (22, 163, 74)
        t = i / max(1, n - 1)
        u, v = (a, b) if t < .5 else (b, c)
        k = t * 2 if t < .5 else (t - .5) * 2
        return "#%02x%02x%02x" % tuple(int(u[j] + (v[j] - u[j]) * k) for j in range(3))

    def __init__(self, master, width=220, height=16, **kw):
        super().__init__(master, width=width, height=height, bg=kw.pop("bg", "white"), highlightthickness=0, bd=0)
        self.w, self.h = width, height
        self.set(None)

    def setfrac(self, frac):
        """Anteil 0..1 direkt (fuer Geschwindigkeit), gleiche Farbleiste."""
        self._draw(0 if frac is None else round(max(0, min(1, frac)) * self.N), False)

    def set(self, rssi, gone=False):
        pr = funk.staerke_prozent(rssi) if rssi is not None else 0
        self._draw(round(pr / 100 * self.N) if rssi is not None else 0, gone)

    def _draw(self, full, gone):
        self.delete("all")
        gap = 3
        sw = (self.w - gap * (self.N - 1)) / self.N
        mixw = lambda c, k: "#" + "".join("%02x" % int(int(c[j:j + 2], 16) * k + 255 * (1 - k)) for j in (1, 3, 5))
        for i in range(self.N):
            x0 = i * (sw + gap)
            on = i < full
            col = mixw(self.farbe(i), (.5 if gone else 1) if on else .22)    # die ganze Leiste bleibt sichtbar, der Rest blass
            self.create_rectangle(x0, 0 if on else self.h * .3, x0 + sw, self.h, fill=col, outline="", width=0)


class FunkInfoWin(ctk.CTkToplevel):
    """Alle Angaben zu einem WLAN-Netz / Bluetooth-Geraet (Klick auf den Namen in der Funk-Liste)."""

    def __init__(self, app, d):
        super().__init__(app)
        self.title("Funk-Info")
        self.geometry("520x560")
        self.configure(fg_color=C["bg"])
        self.after(200, lambda: self.lift())
        self.app, self.key, self.sig = app, d["key"], None
        self._build(d)
        self.after(3000, self._live)

    def _live(self):
        """Haelt das Fenster im Hintergrund aktuell (neue Signalstaerke, Zeiten, Status)."""
        try:
            if not self.winfo_exists():
                return
            d = next((x for x in ((self.app.D.get("funk") or {}).get("dev") or []) if x.get("key") == self.key), None)
            if d:
                sig = repr(sorted((k, v) for k, v in d.items() if not isinstance(v, (dict, list))))
                if sig != self.sig:
                    self.sig = sig
                    for w in self.winfo_children():
                        w.destroy()
                    self._build(d)
            self.after(3000, self._live)
        except Exception:
            pass

    def _build(self, d):
        app = self.app
        ts = lambda t: time.strftime("%d.%m.%Y %H:%M:%S", time.localtime(t)) if t else ""
        label(self, ("WLAN  ·  " if d["typ"] == "wlan" else "Bluetooth  ·  ") + d["anzeige"], 18, "bold", anchor="w", wraplength=470, justify="left").pack(fill="x", padx=22, pady=(18, 8))
        lr = d["rssi"] if d.get("in_range") and d.get("rssi") is not None else d.get("lrssi")
        sb = card(self, corner_radius=12)
        sb.pack(fill="x", padx=16, pady=(0, 6))
        sbar = SigBar(sb, width=440, height=18)
        sbar.pack(padx=14, pady=(10, 4))
        sbar.set(lr, gone=not d.get("in_range"))
        sl = label(sb, ("" if d.get("in_range") else "zuletzt ") + (f"{lr} dBm · {funk.entfernung_text(lr, d['typ'])}" if lr is not None else "kein Signal"), 12, "bold", anchor="w")
        sl.pack(fill="x", padx=16, pady=(0, 4))
        label(sb, "links schlecht (weit weg)  ·  Mitte mittel  ·  rechts sehr gut (nah)", 10, color=C["mu"], anchor="w").pack(fill="x", padx=16, pady=(0, 10))
        box = ctk.CTkScrollableFrame(self, fg_color="transparent", scrollbar_button_color=C["sky2"])
        box.pack(fill="both", expand=True, padx=10)
        rows = [("Kategorie", d["kat"]), ("MAC-Adresse", d["mac"]), ("Hersteller", d.get("vendor", "")), ("Kanal", d.get("kanal", "")),
                ("Verschlüsselung", d.get("sicher", "")), ("Überwacht", "ja" if d["watch"] else "nein"),
                ("Signal jetzt", f"{d['rssi']} dBm" if d["in_range"] else "außer Reichweite"),
                ("Entfernung (grob)", funk.entfernung_text(d["rssi"], d["typ"]) if d["in_range"] else ""),
                ("Beste Stärke", f"{d['best']} dBm" if d.get("best") is not None else ""), ("Gefunden von", d.get("quelle", "")),
                ("Zuerst gesehen", ts(d.get("first"))), ("Zuletzt gesehen", ts(d.get("last")))]
        for k, v in rows:
            if v:
                f = card(box, corner_radius=12)
                f.pack(fill="x", padx=6, pady=3)
                label(f, k, 12, color=C["mu"], anchor="w", width=130).pack(side="left", padx=(14, 6), pady=8)
                label(f, str(v), 13, "bold", anchor="w", wraplength=300, justify="left").pack(side="left", fill="x", expand=True, padx=(0, 12), pady=8)
        button(self, "Auf der Karte zeigen", lambda: (app.show("wohn"), app.pages["wohn"].focus_funk(d), self.destroy()), "primary", height=38).pack(fill="x", padx=22, pady=14)


class FunkRow(ctk.CTkFrame):
    def __init__(self, master, d, app):
        super().__init__(master, fg_color="white", corner_radius=14, border_width=1, border_color=C["line"])
        self.app, self.d, self.cur = app, d, None
        self.grid_columnconfigure(2, weight=1)
        self.typ = badge(self, "WLAN", "white", C["blue"], 11)
        self.typ.grid(row=0, column=0, rowspan=2, padx=(14, 8), pady=12)
        self.bd = badge(self, "NEU", "white", C["warn"], 10)
        self.bar = SigBar(self, width=84, height=10)
        self.bar.grid(row=0, column=1, rowspan=2, padx=6)
        self.n = label(self, "", 14, "bold", anchor="w")
        self.n.grid(row=0, column=2, sticky="sw", pady=(9, 0), padx=6)
        self.s = label(self, "", 11, color=C["mu"], anchor="w")
        self.s.grid(row=1, column=2, sticky="nw", pady=(0, 9), padx=6)
        self.sig = label(self, "", 12, "bold", color=C["blue2"], anchor="e", justify="right")
        self.sig.grid(row=0, column=3, rowspan=2, padx=10)
        self.kat = ctk.CTkOptionMenu(self, values=["Automatisch"] + funk.KATEGORIEN, command=self.set_kat, width=150, height=28, fg_color=C["sky"],
                                     button_color=C["blue"], text_color=C["ink"], dropdown_font=font(12), font=font(11))
        self.kat.grid(row=0, column=4, rowspan=2, padx=(0, 6))
        self.w = button(self, "Überwachen", self.toggle, "soft", width=112, height=32)
        self.w.grid(row=0, column=5, rowspan=2, padx=4)
        self.g = button(self, "Gesehen", lambda: app.funk_act("ack", self.d["key"]), "primary", width=84, height=32)
        self.x = button(self, "🗑 Entfernen", self.forget, "danger", width=104, height=32)
        self.x.grid(row=0, column=7, rowspan=2, padx=(4, 12))
        self.n.bind("<Button-1>", lambda e: FunkInfoWin(self.app, self.d))
        self.n.configure(cursor="hand2")
        self.s.bind("<Button-1>", lambda e: FunkInfoWin(self.app, self.d))
        self.n.bind("<Button-3>", lambda e: self.rename())

    def set_kat(self, v):
        self.app.funk_act("kategorie", self.d["key"], "" if v == "Automatisch" else v)

    def toggle(self):
        self.app.funk_act("watch", self.d["key"], not self.d["watch"])

    def forget(self):
        self.app.funk_act("vergessen", self.d["key"])

    def rename(self):
        dlg = ctk.CTkInputDialog(text="Name für dieses Gerät:", title="Umbenennen")
        v = dlg.get_input()
        if v is not None:
            self.app.funk_act("rename", self.d["key"], v)

    def update(self, d):
        self.d = d
        t = (d["anzeige"], d["in_range"], d["rssi"], d["watch"], d["neu"], d["vendor"], d["kat"], d["kat_auto"])
        if t == self.cur:
            return
        self.cur = t
        self.typ.configure(text="WLAN" if d["typ"] == "wlan" else "BT", fg_color=C["blue"] if d["typ"] == "wlan" else "#7A5CFF")
        self.n.configure(text=d["anzeige"] + (f"   ·   {'Bluetooth' if d['typ'] == 'ble' else 'WLAN'}-Gerät, {d['kat']}" if d["watch"] else ""))
        if d["watch"]:
            self.x.grid_remove()                                   # überwachte Geräte erst nach Ende der Überwachung entfernbar
        else:
            self.x.grid()
        self.kat.set("Automatisch" if d["kat_auto"] else d["kat"])
        info = [d["kat"], d["mac"]]
        if d["vendor"]:
            info.append(d["vendor"])
        if d.get("kanal"):
            info.append("Kanal " + d["kanal"])
        if d.get("sicher"):
            info.append(d["sicher"])
        self.s.configure(text="  ·  ".join(info))
        if d["in_range"]:
            self.bar.set(d["rssi"])
            self.sig.configure(text=f"{d['rssi']} dBm\n{funk.entfernung_text(d['rssi'], d['typ'])}", text_color=C["blue2"])
        else:
            self.bar.set(d.get("lrssi"), gone=True)
            self.sig.configure(text="außer Reichweite\nzuletzt " + time.strftime("%d.%m. %H:%M", time.localtime(d.get("last", 0))) if d.get("last") else "außer Reichweite", text_color=C["mu"])
        self.w.configure(text="✓ Überwacht" if d["watch"] else "Überwachen", fg_color=C["blue"] if d["watch"] else C["sky"],
                         text_color="white" if d["watch"] else C["blue2"])
        if d["neu"]:
            self.bd.place(x=60, y=4)
            self.g.grid(row=0, column=6, rowspan=2, padx=4)
        else:
            self.bd.place_forget()
            self.g.grid_forget()


class FunkPage(Page):
    title, subtitle = "Funk-Umgebung", "WLAN-Netze und Bluetooth-Geräte in Reichweite – auch ohne Verbindung. Alles läuft über den Server (NAS), der PC liefert die Funde."

    def build(self):
        top = card(self.body)
        top.pack(fill="x", pady=7, padx=4)
        r1 = ctk.CTkFrame(top, fg_color="transparent")
        r1.pack(fill="x", padx=20, pady=(16, 6))
        self.sw = ctk.CTkSwitch(r1, text="Überwachung aktiv (alle Geräte)", command=self.set_auto, progress_color=C["blue"], font=font(14, "bold"), text_color=C["ink"])
        self.sw.pack(side="left")
        self.iv = seg(r1, ["30 Sek.", "1 Min.", "5 Min."], self.set_iv, 240)
        self.iv.pack(side="right")
        label(r1, "Prüfung alle", 12, color=C["mu"]).pack(side="right", padx=8)
        r2 = ctk.CTkFrame(top, fg_color="transparent")
        r2.pack(fill="x", padx=20, pady=(0, 6))
        self.cw = ctk.CTkCheckBox(r2, text="WLAN-Netze", command=self.set_types, fg_color=C["blue"], font=font(13), text_color=C["ink"])
        self.cb = ctk.CTkCheckBox(r2, text="Bluetooth", command=self.set_types, fg_color=C["blue"], font=font(13), text_color=C["ink"])
        self.cw.pack(side="left", padx=(0, 18))
        self.cb.pack(side="left", padx=(0, 18))
        self.scanb = button(r2, "Jetzt suchen", self.scan_now, "primary", width=130, height=34)
        self.scanb.pack(side="right")
        lib = sounds.library()
        self.tonmap = {n: i for i, n in lib}
        self.ton = ctk.CTkOptionMenu(r2, values=["Kein Ton"] + [n for _, n in lib], command=self.set_ton, width=210, fg_color=C["sky"],
                                     button_color=C["blue"], text_color=C["ink"], dropdown_font=font(12), font=font(12))
        self.ton.pack(side="right", padx=8)
        label(r2, "Alarmton", 12, color=C["mu"]).pack(side="right")
        r3 = ctk.CTkFrame(top, fg_color="transparent")
        r3.pack(fill="x", padx=20, pady=(0, 6))
        self.me = ctk.CTkCheckBox(r3, text="Dieser PC sucht mit (WLAN/Bluetooth dieses Rechners)", command=self.set_me, fg_color=C["blue"], font=font(13), text_color=C["ink"])
        self.me.pack(side="left")
        if self.app.gui.get("funk_scan", True):
            self.me.select()
        self.st = label(top, "", 12, color=C["mu"], anchor="w", justify="left", wraplength=820)
        self.st.pack(fill="x", padx=20, pady=(0, 14))
        bar = ctk.CTkFrame(self.body, fg_color="transparent")
        bar.pack(fill="x", padx=4, pady=(4, 6))
        self.f = seg(bar, ["WLAN", "Bluetooth", "Überwacht", "Neu", "Alle"], lambda v: self.refresh(), 440)
        self.f.set("WLAN")
        self.f.pack(side="left")
        button(bar, "Karte", lambda: self.app.show("wohn"), "primary", width=90, height=34).pack(side="right", padx=4)
        button(bar, "Alle bestätigen", lambda: self.app.funk_act("ack"), "soft", width=130, height=34).pack(side="right", padx=4)
        button(bar, "Liste leeren", self.leeren, "soft", width=110, height=34).pack(side="right", padx=4)
        self.katf = ctk.CTkOptionMenu(bar, values=["Alle Kategorien"] + funk.KATEGORIEN, command=lambda v: self.refresh(), width=190, height=34, fg_color=C["sky"],
                                      button_color=C["blue"], text_color=C["ink"], dropdown_font=font(12), font=font(12))
        self.katf.pack(side="right", padx=8)
        self.box = ctk.CTkFrame(self.body, fg_color="transparent")
        self.box.pack(fill="x", padx=4)
        self.lst = RowList(self.box, lambda p, d: FunkRow(p, d, self.app), "Noch nichts gefunden. „Jetzt suchen“ drücken.")
        c = self.section("Ereignisse", "Neu entdeckte Funkgeräte und Überwachte, die in Reichweite kommen oder weg sind.")
        self.evl = label(c.inner, "", 12, anchor="w", justify="left", wraplength=820)
        self.evl.pack(fill="x")
        self.cfg_seen = None
        self.refresh()

    def cfg(self):
        return (self.app.D.get("funk") or {}).get("cfg", {})

    def leeren(self):
        if messagebox.askyesno("Liste leeren", "Alle nicht überwachten WLAN- und Bluetooth-Geräte und die Ereignisse löschen?\nÜberwachte Geräte bleiben in der Liste. Die gelöschten verschwinden auch vom Radar."):
            self.app.funk_act("leeren")

    def set_auto(self):
        self.app.funk_act("cfg", None, {"auto": bool(self.sw.get())})
        if self.sw.get():
            self.scan_now()

    def set_iv(self, v):
        self.app.funk_act("cfg", None, {"intervall": {"30 Sek.": 30, "1 Min.": 60, "5 Min.": 300}[v]})

    def set_types(self):
        self.app.funk_act("cfg", None, {"wlan": bool(self.cw.get()), "ble": bool(self.cb.get())})

    def set_me(self):
        self.app.gui["funk_scan"] = bool(self.me.get())
        save_gui(self.app.gui)

    def set_ton(self, name):
        sid = self.tonmap.get(name, "")
        self.app.funk_act("cfg", None, {"ton": sid})
        if sid:
            sounds.play(sid)

    def scan_now(self):
        self.scanb.configure(text="Suche läuft …", state="disabled")
        self.app.bg(self.app.funk_scan_once, lambda r: (self.scanb.configure(text="Jetzt suchen", state="normal"), self.app.poke.set()))

    def refresh(self):
        F = self.app.D.get("funk")
        if not F:
            return
        cfg = F["cfg"]
        if cfg != self.cfg_seen:
            self.cfg_seen = dict(cfg)
            (self.sw.select if cfg["auto"] else self.sw.deselect)()
            self.iv.set({30: "30 Sek.", 60: "1 Min.", 300: "5 Min."}.get(cfg["intervall"], "30 Sek."))
            (self.cw.select if cfg["wlan"] else self.cw.deselect)()
            (self.cb.select if cfg["ble"] else self.cb.deselect)()
            self.ton.set(sounds.label(cfg["ton"]) if cfg["ton"] else "Kein Ton")
        art = {"WLAN": "wlan", "Bluetooth": "ble", "Überwacht": "watch", "Neu": "neu", "Alle": None}[self.f.get()]
        items = [d for d in F["dev"] if art is None or (art == "watch" and d["watch"]) or (art == "neu" and d["neu"]) or d["typ"] == art]
        kf = self.katf.get()
        if kf != "Alle Kategorien":
            items = [d for d in items if d["kat"] == kf]
        self.lst.empty.configure(text="Nichts in dieser Liste. „Jetzt suchen“ drücken oder die Überwachung einschalten.")
        self.lst.sync(items, lambda x: x["key"])
        n_in = sum(1 for d in F["dev"] if d["in_range"])
        q = F.get("quellen", {})
        quellen = "  ·  ".join(f"{k} ({time.strftime('%H:%M:%S', time.localtime(v['zeit']))})" for k, v in q.items()) or "noch kein Scanner hat gemeldet"
        hint = []
        for k, v in q.items():
            for n, t in (("WLAN", "wlan"), ("Bluetooth", "ble")):
                m = v.get("status", {}).get(t)
                if m and m != funk.STATUS_OK:
                    hint.append(f"{k} – {n}: {m}")
        self.st.configure(text=f"{n_in} Geräte in Reichweite  ·  Scanner: {quellen}" + ("\n" + "\n".join(hint) if hint else "") +
                          "\nDie Entfernung ist nur eine grobe Schätzung aus der Signalstärke.")
        ev = F["events"][-12:][::-1]
        self.evl.configure(text="\n".join(f"{e['zeit'][5:16]}   {e['art']:<4}  {'WLAN' if e['typ'] == 'wlan' else 'BT  '}  {e['name']}  –  {e['text']}" for e in ev) or "Noch keine Ereignisse.")


# ---------------------------------------------------------------- Seite: Wohnung (Grundriss mit Markierungen)
WOHNF = os.path.join(DATA_DIR, "wohnung.json")
WOHN_DEFAULT = {  # grober 4-Raum-Grundriss (Meter), frei aenderbar - Doppelklick auf ein Zimmer aendert Name und Mass
    "rooms": [{"n": "Wohnzimmer", "x": 0.0, "y": 0.0, "w": 4.6, "h": 4.0}, {"n": "Schlafzimmer", "x": 4.6, "y": 0.0, "w": 3.6, "h": 4.0},
              {"n": "Kinderzimmer", "x": 0.0, "y": 4.0, "w": 3.4, "h": 3.2}, {"n": "Küche", "x": 3.4, "y": 4.0, "w": 2.8, "h": 3.2},
              {"n": "Bad / Flur", "x": 6.2, "y": 4.0, "w": 2.0, "h": 3.2}],
    "doors": [{"x": 3.6, "y": 4.0, "o": "h"}, {"x": 4.6, "y": 2.0, "o": "v"}, {"x": 5.2, "y": 4.0, "o": "h"}, {"x": 6.2, "y": 5.4, "o": "v"}],
    "marks": []}

WOHN_VORLAGEN = core.WOHN_VORLAGEN
WOHN_DEFAULT = {**json.loads(json.dumps(next(iter(WOHN_VORLAGEN.values())))), "marks": []}
FESTE = [("pc", "PC mit Bluetooth-Modul", "#1E9E5A"), ("r1", "Router Fritzbox", "#F59E0B"), ("r2", "Router Internet-Hub", "#E07B00")]


SWEEP = 4.5          # Sekunden fuer eine Radar-Umdrehung - es dreht sich nur einmal pro Suchlauf


def angdiff(a, b):
    return (a - b + 180) % 360 - 180


COMPASS = ["Osten", "Südosten", "Süden", "Südwesten", "Westen", "Nordwesten", "Norden", "Nordosten"]


def compass(deg):
    """Bildschirmwinkel (0 = rechts, im Uhrzeigersinn) -> Himmelsrichtung auf dem Plan (oben = Norden)."""
    return COMPASS[int(((deg % 360) + 22.5) // 45) % 8]


class WohnungPage(Page):
    title, subtitle = "Wohnung", "Zwei Radare gleichzeitig – Bluetooth geht vom PC aus, WLAN vom Router"
    RINGCOL = {"ble": "#7A5CFF", "wlan": "#F59E0B"}
    BEAM = {"ble": (47, 107, 255), "wlan": (245, 158, 11)}
    GRID = {"ble": ("#C9DAFF", "#8AA6E6", "#9DBBFF"), "wlan": ("#F8DDB0", "#C98A1A", "#F2C477")}
    RNAME = {"ble": "Bluetooth-Radar (PC)", "wlan": "WLAN-Radar (Router)"}
    RCEN = {"ble": "pc", "wlan": "r1"}

    def build(self):
        self.plan = self.load()
        self.zoom, self.pan, self.drag = 1.0, [0.0, 0.0], None
        self.sel = {}                                   # key -> Checkbox-Variable
        self.radar = tk.BooleanVar(value=True)
        self.found, self.seen, self.boxes = {}, None, []
        self.scan_t, self.moving, self.has_neu = {"ble": None, "wlan": None}, False, False
        self.sweep0 = {"ble": time.time(), "wlan": time.time()}          # jedes Radar dreht nach seinem eigenen Suchlauf
        self.calib, self.ncal = {"ble": 1.0, "wlan": 1.0}, {"ble": 0, "wlan": 0}
        self.last_scan_local, self._sec = {"ble": time.time(), "wlan": time.time()}, 0
        self.meas, self.mhover = None, None
        self.dirty, self.saved_at, self.ph = False, None, None
        self.csig = None
        row = ctk.CTkFrame(self.body, fg_color="transparent")
        row.pack(fill="both", expand=True, padx=4)
        row.grid_columnconfigure(1, weight=1)
        row.grid_rowconfigure(0, weight=1)
        # ---- links: Werkzeuge
        left = ctk.CTkScrollableFrame(row, width=244, fg_color=C["card"], corner_radius=18, border_width=1, border_color=C["line"], scrollbar_button_color=C["sky2"])
        left.grid(row=0, column=0, sticky="ns", padx=(0, 8))
        sv = ctk.CTkFrame(left, fg_color="transparent")
        sv.pack(fill="x", padx=12, pady=(12, 0))
        button(sv, "💾  Speichern", self.push, "primary", height=36, width=130).pack(side="left")
        button(sv, "Laden", self.pull, "soft", height=36, width=70).pack(side="left", padx=6)
        self.st = label(left, "", 11, "bold", C["mu"], anchor="w", justify="left", wraplength=236)
        self.st.pack(fill="x", padx=14, pady=(4, 6))
        self.vorl = ctk.CTkOptionMenu(left, values=["Vorlage laden …"] + list(WOHN_VORLAGEN), command=self.load_vorlage, width=238, fg_color=C["sky"],
                                      button_color=C["blue"], text_color=C["ink"], dropdown_font=font(11), font=font(12))
        self.vorl.pack(padx=12, pady=(0, 0))
        self.mode = seg(left, ["Markieren", "Zimmer", "Türen"], lambda v: self.hint(), 238)
        self.mode.pack(padx=12, pady=(8, 4))
        self.hl = label(left, "", 11, color=C["mu"], anchor="w", justify="left", wraplength=236)
        self.hl.pack(fill="x", padx=14, pady=(0, 4))
        self.info = label(left, "", 11, "bold", C["ink"], anchor="w", justify="left", wraplength=236)
        self.info.pack(fill="x", padx=14, pady=(0, 4))
        self.sigbar = SigBar(left, width=224, height=14, bg=C["bg"])
        self.sigtxt = label(left, "", 10, color=C["mu"], anchor="w")
        self.act_fr = ctk.CTkFrame(left, fg_color="transparent")
        self.act_fr.pack(fill="x", padx=12, pady=(0, 4))
        zr = ctk.CTkFrame(left, fg_color="transparent")
        zr.pack(fill="x", padx=12, pady=(0, 4))
        button(zr, "＋", lambda: self.zoom_at(None, None, 1.3), "soft", height=28, width=44).pack(side="left")
        button(zr, "－", lambda: self.zoom_at(None, None, 1 / 1.3), "soft", height=28, width=44).pack(side="left", padx=4)
        button(zr, "⤢ Einpassen", self.fit, "soft", height=28, width=100).pack(side="left")
        self.zl = label(zr, "100 %", 11, color=C["mu"])
        self.zl.pack(side="right", padx=4)
        button(left, "◎  Radar jetzt suchen", self.radar_now, "primary", height=32).pack(fill="x", padx=12, pady=(0, 4))
        ctk.CTkCheckBox(left, text="Radar-Effekt", variable=self.radar, command=self.draw, fg_color=C["blue"], font=font(12), text_color=C["ink"]).pack(anchor="w", padx=16, pady=(0, 2))
        label(left, "Feste Punkte", 13, "bold", anchor="w").pack(fill="x", padx=14)
        for k, t, col in FESTE:
            v = tk.BooleanVar(value=any(m["kind"] == k for m in self.plan["marks"]))
            self.sel[k] = v
            ctk.CTkCheckBox(left, text=t, variable=v, command=lambda k=k, t=t: self.tick(k, "fest", t), fg_color=col, hover_color=col,
                            font=font(12), text_color=C["ink"]).pack(anchor="w", padx=16, pady=2)
        label(left, "WLAN-Netze & Bluetooth", 13, "bold", anchor="w").pack(fill="x", padx=14, pady=(8, 0))
        self.fl = ctk.CTkScrollableFrame(left, fg_color="transparent", height=170, scrollbar_button_color=C["sky2"])
        self.fl.pack(fill="both", expand=True, padx=4, pady=(2, 4))
        self.fkeys = None
        button(left, "Alle Markierungen entfernen", self.clear_marks, "danger", height=30).pack(fill="x", padx=12, pady=(0, 4))
        button(left, "Grundriss zurücksetzen", self.reset_plan, "soft", height=30).pack(fill="x", padx=12, pady=(0, 10))
        # ---- Mitte: Radar auf dem Grundriss
        self.cv = tk.Canvas(row, bg="white", highlightthickness=1, highlightbackground=C["line"], height=560)
        self.cv.grid(row=0, column=1, sticky="nsew")
        self.cv.bind("<Configure>", lambda e: self.draw())
        self.cv.bind("<Button-1>", self.down)
        self.cv.bind("<B1-Motion>", self.move)
        self.cv.bind("<ButtonRelease-1>", self.up)
        self.cv.bind("<Button-3>", self.rclick)
        self.cv.bind("<Double-Button-1>", self.dbl)
        self.cv.bind("<Motion>", self.hover)
        self.cv.bind("<Escape>", lambda e: self.meas_cancel())
        self.cv.bind("<MouseWheel>", self.wheel)
        self.cv.bind("<Button-4>", lambda e: self.zoom_at(e.x, e.y, 1.2))
        self.cv.bind("<Button-5>", lambda e: self.zoom_at(e.x, e.y, 1 / 1.2))
        self.cv.bind("<Button-2>", self.pan_start)
        self.cv.bind("<B2-Motion>", self.pan_move)
        self.cv.bind("<ButtonRelease-2>", lambda e: setattr(self, "drag", None))
        # ---- rechts: beobachtete Geraete, immer sichtbar
        right = card(row, width=236)
        right.grid(row=0, column=2, sticky="ns", padx=(8, 0))
        right.grid_propagate(False)
        label(right, "Beobachtet", 15, "bold", anchor="w").pack(fill="x", padx=14, pady=(12, 0))
        label(right, "immer sichtbar – anklicken zeigt das Gerät auf dem Plan", 10, color=C["mu"], anchor="w", wraplength=210, justify="left").pack(fill="x", padx=14)
        self.wl = ctk.CTkScrollableFrame(right, fg_color="transparent", scrollbar_button_color=C["sky2"])
        self.wl.pack(fill="both", expand=True, padx=4, pady=(4, 8))
        self.wsig = None
        self.hint()
        self.upd_status()
        self._spin()

    # ---- Radar-Takt: ruhig und gleichmaessig, nur die bewegten Teile werden neu gezeichnet
    def _spin(self):
        try:
            if self.winfo_exists():
                if self.winfo_ismapped() and self.radar.get() and not self.drag:
                    if self.animate():
                        self.draw()
                    else:
                        self.frame()
                self.after(50, self._spin)
        except tk.TclError:
            pass

    # ---- Speichern / Laden
    def load(self):
        try:
            with open(WOHNF, encoding="utf-8") as f:
                p = json.load(f)
            if isinstance(p, dict) and "rooms" in p:
                p.setdefault("doors", [])
                p.setdefault("marks", [])
                return p
        except Exception:
            pass
        return json.loads(json.dumps(WOHN_DEFAULT))

    def save(self):
        """Sofort lokal sichern (nichts geht verloren) - auf den Server kommt es mit „Speichern“."""
        try:
            with open(WOHNF, "w", encoding="utf-8") as f:
                json.dump(self.plan, f, ensure_ascii=False, indent=1)
        except Exception:
            pass
        self.dirty = True
        self.upd_status()

    def push(self):
        self.save()
        def ok():
            self.dirty, self.saved_at = False, time.strftime("%H:%M")
            self.upd_status()
        self.app.post("/api/wohnung", self.plan, ok="Gespeichert – auch auf dem Server (Handy und Web sehen es jetzt auch)", after=ok)

    def pull(self):
        def got(r):
            if isinstance(r, Exception) or not isinstance(r, dict) or "rooms" not in r:
                self.app.toast("Auf dem Server ist noch nichts gespeichert" if not isinstance(r, Exception) else str(r), True)
                return
            if not messagebox.askyesno("Vom Server laden", "Der gespeicherte Stand vom Server ersetzt den jetzigen. Weiter?"):
                return
            r.setdefault("doors", [])
            r.setdefault("marks", [])
            self.plan = r
            self.sync_ticks()
            self.dirty, self.saved_at = False, time.strftime("%H:%M")
            self.save_local_only()
            self.upd_status()
            self.draw()
        self.app.bg(lambda: self.app.api.req("/api/wohnung"), got)

    def save_local_only(self):
        try:
            with open(WOHNF, "w", encoding="utf-8") as f:
                json.dump(self.plan, f, ensure_ascii=False, indent=1)
        except Exception:
            pass

    def upd_status(self):
        if self.dirty:
            self.st.configure(text="● Änderungen noch nicht auf dem Server – „Speichern“ drücken", text_color=C["warn"])
        else:
            self.st.configure(text="✓ Gespeichert" + (f" um {self.saved_at}" if self.saved_at else " (lokal)"), text_color=C["ok"])

    def hint(self):
        self.hl.configure(text={"Markieren": "Häkchen setzen. Feste Punkte (PC, Router) mit der Maus an die richtige Stelle ziehen. Bluetooth-Geräte liegen auf ihrem Ring um den PC, WLAN-Netze auf ihrem Ring um den Router – ziehen ändert nur die Richtung. Rechtsklick entfernt.",
                                "Zimmer": "Auf leerer Fläche ziehen = neues Zimmer. Zimmer ziehen = verschieben. Doppelklick = Name und Maß ändern. Rechtsklick = löschen.",
                                "Türen": "Klick auf eine Wand = Tür setzen (waagerecht). Klick auf eine Tür = drehen. Rechtsklick = löschen."}[self.mode.get()])

    # ---- Zoomen und Verschieben
    # ---- Einmessen: Standort eines Geräts anklicken, daraus wird die Reichweite abgeglichen
    def meas_start(self, key):
        fd = self.funk_by().get(key)
        typ = (fd or {}).get("typ", "ble")
        if self.cen(typ)["prov"]:
            self.app.toast("Einmessen braucht den " + ("PC-Punkt – links „PC mit Bluetooth-Modul“" if typ == "ble" else "Router-Punkt – links „Router Fritzbox“") + " ankreuzen", True)
            return
        if not fd or not fd.get("in_range") or fd.get("rssi") is None:
            self.app.toast("Das Gerät ist gerade nicht in Reichweite – zum Einmessen braucht es ein aktuelles Signal", True)
            return
        if not any(q.get("key") == key for q in self.plan["marks"]):
            self.focus_funk(fd)
        self.meas, self.mhover = key, None
        self.cv.configure(cursor="crosshair")
        self.cv.focus_set()
        self.info.configure(text=f"📏 Einmessen: {fd['anzeige']}\nFahre über die Karte und klicke dorthin, wo das Gerät wirklich steht. Rechtsklick oder Esc bricht ab.")
        self.draw()

    def meas_cancel(self):
        self.meas, self.mhover = None, None
        self.cv.configure(cursor="")
        self.cv.delete("meas")

    def meas_draw(self):
        cv = self.cv
        cv.delete("meas")
        fd = self.funk_by().get(self.meas)
        pc = self.cen(fd["typ"]) if fd else None
        if not (self.meas and fd and pc and self.mhover):
            return
        est = funk.schaetze_entfernung(fd["rssi"], fd["typ"]) if fd.get("rssi") is not None else None
        if not est:
            return
        a, b = self.px(pc["x"], pc["y"])
        s = self.geo()[0]
        mx, my = self.mt(*self.mhover)
        tru = math.hypot(mx - pc["x"], my - pc["y"])
        rr = est * s
        cv.create_oval(a - rr, b - rr, a + rr, b + rr, outline="#7A5CFF", dash=(5, 4), width=2, tags="meas")
        cv.create_line(a, b, self.mhover[0], self.mhover[1], fill=C["blue"], width=2, tags="meas")
        f = tru / est if tru > 0.3 else 1.0
        t = f"Abstand zum {'PC' if fd['typ'] == 'ble' else 'Router'}: {tru:.1f} m\nSignal sagt: {est:.1f} m  (lila Ring)\n→ Faktor {f:.2f}"
        x0, y0 = self.mhover[0] + 14, self.mhover[1] + 14
        cv.create_rectangle(x0 - 4, y0 - 3, x0 + 190, y0 + 46, fill="white", outline=C["blue"], tags="meas")
        cv.create_text(x0, y0, anchor="nw", text=t, fill=C["ink"], font=(K.FONT, 9, "bold"), tags="meas")

    def hover(self, e):
        if self.meas:
            self.mhover = (e.x, e.y)
            self.meas_draw()

    def meas_place(self, e):
        key = self.meas
        m = next((q for q in self.plan["marks"] if q.get("key") == key), None)
        if not m:
            self.meas_cancel()
            return
        mx, my = self.mt(e.x, e.y)
        m["x"], m["y"], m["pin"] = round(mx, 2), round(my, 2), True
        self.meas_cancel()
        self.wsig = None
        self.save()
        self.calibrate()
        typ = "ble" if m["kind"] == "ble" else "wlan"
        self.app.toast(f"Eingemessen – Abgleichfaktor {self.calib[typ]:.2f} für alle {'Bluetooth' if typ == 'ble' else 'WLAN'}-Geräte. Das Gerät ist jetzt angepinnt.")
        self.show_info(m)
        self.draw()

    def radar_now(self):
        """Sofort eine Radar-Runde und ein neuer Suchlauf des PCs."""
        for t_ in self.sweep0:
            self.sweep0[t_] = time.time()
            self.last_scan_local[t_] = time.time()
        self.retarget()
        self.app.bg(self.app.funk_scan_once, lambda r: self.app.poke.set())
        self.draw()

    def zoom_at(self, cx, cy, f):
        W, H = max(self.cv.winfo_width(), 300), max(self.cv.winfo_height(), 300)
        cx, cy = (W / 2, H / 2) if cx is None else (cx, cy)
        mx, my = self.mt(cx, cy)
        z = max(0.4, min(8.0, self.zoom * f))
        self.zoom = z
        s, ox, oy = self.geo()
        self.pan[0] += cx - (ox + mx * s)
        self.pan[1] += cy - (oy + my * s)
        self.zl.configure(text=f"{int(z * 100)} %")
        self.draw()

    def wheel(self, e):
        self.zoom_at(e.x, e.y, 1.2 if e.delta > 0 else 1 / 1.2)

    def fit(self):
        self.zoom, self.pan = 1.0, [0.0, 0.0]
        self.zl.configure(text="100 %")
        self.draw()

    def pan_start(self, e):
        self.drag = ("pan", e.x, e.y, self.pan[0], self.pan[1])

    def pan_move(self, e):
        if self.drag and self.drag[0] == "pan":
            self.pan = [self.drag[3] + e.x - self.drag[1], self.drag[4] + e.y - self.drag[2]]
            self.draw()

    # ---- Umrechnung Meter <-> Pixel
    def geo(self):
        W, H = max(self.cv.winfo_width(), 300), max(self.cv.winfo_height(), 300)
        rs = self.plan["rooms"]
        mw = max([r["x"] + r["w"] for r in rs] + [8.5]) + 1.0
        mh = max([r["y"] + r["h"] for r in rs] + [7.5]) + 1.0
        s = min((W - 40) / mw, (H - 40) / mh) * self.zoom
        return s, 20 + self.pan[0], 20 + self.pan[1]

    def px(self, x, y):
        s, ox, oy = self.geo()
        return ox + x * s, oy + y * s

    def mt(self, px, py):
        s, ox, oy = self.geo()
        return (px - ox) / s, (py - oy) / s

    @staticmethod
    def snap(v, st=0.1):
        return round(v / st) * st

    # ---- Modell: wo sitzt was?
    def fixed(self, kind):
        return next((m for m in self.plan["marks"] if m["kind"] == kind), None)

    def funk_by(self):
        return {d["key"]: d for d in ((self.app.D.get("funk") or {}).get("dev") or [])}

    def inside(self, x, y):
        return any(r["x"] <= x <= r["x"] + r["w"] and r["y"] <= y <= r["y"] + r["h"] for r in self.plan["rooms"])

    def arcs_ok(self, pc, d):
        return [self.inside(pc["x"] + d * math.cos(math.radians(a)), pc["y"] + d * math.sin(math.radians(a))) for a in range(0, 360, 5)]

    def best_angle(self, pc, d, prefer=None):
        """Bildschirmwinkel: Mitte des laengsten Bogens des Entfernungsrings, der innerhalb der Wohnung liegt."""
        ok = self.arcs_ok(pc, d)
        if prefer is not None and ok[int(prefer % 360 // 5)]:
            return prefer
        best, run, start = (0, 0), 0, 0
        for k in range(144):
            if ok[k % 72]:
                if run == 0:
                    start = k
                run += 1
                if run > best[0] and run <= 72:
                    best = (run, start)
            else:
                run = 0
        return prefer if prefer is not None and best[0] == 0 else ((best[1] + best[0] / 2) * 5) % 360 if best[0] else 0.0

    def cen(self, typ):
        """Mittelpunkt des Radars: Bluetooth = PC, WLAN = Router (Fritzbox). Fehlt der Punkt, gilt vorläufig die Mitte der Wohnung."""
        m = self.fixed(self.RCEN[typ])
        if m:
            return {"x": m["x"], "y": m["y"], "prov": False}
        cx, cy = self.center()
        return {"x": cx + (-1.0 if typ == "ble" else 1.0), "y": cy, "prov": True}

    @staticmethod
    def ftyp(m):
        return "ble" if m["kind"] == "ble" else "wlan"

    def cm(self, m):
        return self.cen(self.ftyp(m))

    def ref(self, m):
        return "PC" if m["kind"] == "ble" else ("PC aus" if self.bound(m) else "Router")

    @staticmethod
    def lastr(fd):
        """Aktuelle Signalstärke, sonst die zuletzt gemessene."""
        if fd.get("in_range") and fd.get("rssi") is not None:
            return fd["rssi"]
        return fd.get("lrssi", fd.get("best"))

    def dist_of(self, m, fd):
        r = self.lastr(fd) if fd else None
        if r is not None:
            d = funk.schaetze_entfernung(r, fd["typ"])
            if d:
                m["d"] = round(d * (1.0 if m.get("pin") else self.calib.get(fd["typ"], 1.0)), 2)
        return m.get("d")

    def mpos(self, m, fd=None):
        """Position (Meter) einer Markierung. Freie Geräte sitzen auf dem Ring um den Radar-Mittelpunkt (Bluetooth: PC, WLAN: Router) –
        auch wenn sie gerade nicht da sind: dann an der Stelle ihrer letzten Signalstärke."""
        if not self.free(m):
            return m.get("x"), m.get("y")
        pc = self.cm(m)
        d = self.dist_of(m, fd)
        if d is None:
            d = m.get("d") or math.hypot(m.get("x", pc["x"] + 2) - pc["x"], m.get("y", pc["y"]) - pc["y"]) or 2.0
            m["d"] = round(d, 2)
        rm = self.rmax(pc)
        far = d > rm                                           # weiter weg als die Wohnung groß ist: am Rand des Radars anzeigen
        if far:
            d = rm
        if "ang" not in m:
            if "x" in m and "y" in m:
                m["ang"] = math.degrees(math.atan2(m["y"] - pc["y"], m["x"] - pc["x"])) % 360
            else:
                m["ang"] = random.uniform(0, 360) if far else self.best_angle(pc, d)
        elif not far and not self.inside(pc["x"] + d * math.cos(math.radians(m["ang"])), pc["y"] + d * math.sin(math.radians(m["ang"]))):
            m["ang"] = self.best_angle(pc, d, m["ang"])
        da = m.setdefault("da", m["ang"])
        return pc["x"] + d * math.cos(math.radians(da)), pc["y"] + d * math.sin(math.radians(da))

    def rmax(self, pc):
        return max([math.hypot(r["x"] + dx - pc["x"], r["y"] + dy - pc["y"]) for r in self.plan["rooms"] for dx in (0, r["w"]) for dy in (0, r["h"])] + [3.0]) + 0.6

    def animate(self):
        """Bluetooth-Geraete gleiten nach jedem Suchlauf sanft auf ihre neue geschaetzte Position."""
        mv = False
        for m in self.plan["marks"]:
            if self.free(m) and "ang" in m:
                df = angdiff(m["ang"], m.get("da", m["ang"]))
                if abs(df) > 0.6:
                    m["da"] = (m.get("da", m["ang"]) + df * 0.22) % 360
                    mv = True
                else:
                    m["da"] = m["ang"]
        self.moving = mv
        return mv

    def retarget(self, typ=None):
        """Neuer Suchlauf: die Richtung jedes Geräts dieses Radars wird neu geschätzt (leicht weiter, nur innerhalb der Wohnung)."""
        fb = self.funk_by()
        for m in self.plan["marks"]:
            fd = fb.get(m.get("key"))
            if not self.free(m) or not (fd and fd.get("in_range")) or "ang" not in m or (typ and self.ftyp(m) != typ):
                continue
            pc = self.cm(m)
            d = self.dist_of(m, fd) or 2.0
            if d > self.rmax(pc):
                m["ang"] = (m["ang"] + random.uniform(-35, 35)) % 360
                continue
            for _ in range(14):
                a = (m["ang"] + random.uniform(-35, 35)) % 360
                if self.inside(pc["x"] + d * math.cos(math.radians(a)), pc["y"] + d * math.sin(math.radians(a))):
                    m["ang"] = a
                    break
            else:
                m["ang"] = self.best_angle(pc, d, m["ang"])

    def bound(self, m):
        """Nur auf ausdrücklichen Wunsch (Rechtsklick): WLAN-Netz als Kästchen am Router. Sonst laufen alle WLAN-Netze frei auf dem Router-Radar – fest ist nur, was angepinnt ist."""
        return bool(m.get("router"))

    def free(self, m):
        """Freilaufend = wird vom Radar geschätzt und bewegt sich mit jedem Suchlauf (nicht angepinnt)."""
        return not m.get("pin") and (m["kind"] == "ble" or (m["kind"] == "wlan" and not self.bound(m)))

    def toggle_bound(self, m):
        m["router"] = not self.bound(m)
        for k in ("ang", "da", "x", "y", "d"):
            m.pop(k, None)
        self.save()
        self.draw()

    def wlan_marks(self):
        return [m for m in self.plan["marks"] if m["kind"] == "wlan"]

    # ---- Zeichnen (ruhender Teil)
    def draw(self):
        cv = self.cv
        cv.delete("all")
        self.boxes = []
        s, ox, oy = self.geo()
        W, H = cv.winfo_width(), cv.winfo_height()
        x = float(math.floor(-ox / s))
        while ox + x * s < W:
            cv.create_line(ox + x * s, 0, ox + x * s, H, fill="#EEF3FB")
            x += 1.0
        y = float(math.floor(-oy / s))
        while oy + y * s < H:
            cv.create_line(0, oy + y * s, W, oy + y * s, fill="#EEF3FB")
            y += 1.0
        for r in self.plan["rooms"]:
            a, b = self.px(r["x"], r["y"])
            c, d = self.px(r["x"] + r["w"], r["y"] + r["h"])
            cv.create_rectangle(a, b, c, d, fill="#EEF6EE" if "Balkon" in r["n"] else "#F6F9FF", outline=C["blue2"], width=3)
            cv.create_text((a + c) / 2, b + 16, text=r["n"], fill=C["ink"], font=(K.FONT, 12, "bold"))
            cv.create_text((a + c) / 2, b + 34, text=f"{r['w']:.1f} × {r['h']:.1f} m  ·  ca. {r['w'] * r['h']:.0f} m²", fill=C["mu"], font=(K.FONT, 9))
        for dr in self.plan["doors"]:
            x0, y0 = self.px(dr["x"], dr["y"])
            L = 0.9 * s
            if dr["o"] == "h":
                cv.create_line(x0, y0, x0 + L, y0, fill="white", width=6)
                cv.create_arc(x0 - L, y0 - L, x0 + L, y0 + L, start=0, extent=90, style="arc", outline=C["warn"], width=2)
                cv.create_line(x0, y0, x0, y0 + L, fill=C["warn"], width=2)
            else:
                cv.create_line(x0, y0, x0, y0 + L, fill="white", width=6)
                cv.create_arc(x0 - L, y0 - L, x0 + L, y0 + L, start=270, extent=90, style="arc", outline=C["warn"], width=2)
                cv.create_line(x0, y0, x0 + L, y0, fill=C["warn"], width=2)
        fb = self.funk_by()
        # Entfernungsringe: Bluetooth um den PC, WLAN um den Router – auch für Geräte, die gerade nicht da sind (dann blass, nach letzter Signalstärke)
        for m in self.plan["marks"]:
            if not self.free(m):
                continue
            fd = fb.get(m.get("key"))
            if not fd:
                continue
            d = self.dist_of(m, fd)
            c = self.cm(m)
            if not d or d > self.rmax(c):
                continue
            a, b = self.px(c["x"], c["y"])
            rr = d * s
            col = self.RINGCOL[m["kind"]]
            if not fd.get("in_range"):
                cv.create_oval(a - rr, b - rr, a + rr, b + rr, outline=mix(col, "#FFFFFF", 0.78), dash=(2, 7), width=1)
                continue
            cv.create_oval(a - rr, b - rr, a + rr, b + rr, outline=mix(col, "#FFFFFF", 0.7), dash=(3, 5), width=1)
            ok = self.arcs_ok(c, d)
            for i, v in enumerate(ok):
                if v:
                    cv.create_arc(a - rr, b - rr, a + rr, b + rr, start=-(i * 5) - 5, extent=5.5, style="arc", outline=mix(col, "#FFFFFF", 0.35), width=3)
        # feste Punkte, Bluetooth, WLAN, IP-Geraete
        for m in self.plan["marks"]:
            if m["kind"] == "wlan" and not m.get("pin") and self.bound(m):
                continue
            fd = fb.get(m.get("key"))
            mx, my = self.mpos(m, fd)
            if mx is None:
                continue
            px_, py_ = self.px(mx, my)
            col = {"pc": "#1E9E5A", "r1": "#F59E0B", "r2": "#E07B00", "ble": "#7A5CFF", "wlan": "#EA8A0A", "ip": C["blue"]}.get(m["kind"], C["blue"])
            gone = m["kind"] in ("ble", "wlan") and not (fd and fd.get("in_range"))
            if m["kind"] == "ip":
                dv = next((x for x in (self.app.D.get("state") or {}).get("devices", []) if x["ip"] == m.get("key")), None)
                col = C["ok"] if dv and dv["status"] == "EIN" else C["bad"] if dv else C["mu"]
            if gone:
                col = mix(col, "#FFFFFF", 0.5)
            if m["kind"] in ("pc", "r1", "r2"):
                cv.create_rectangle(px_ - 12, py_ - 12, px_ + 12, py_ + 12, fill=col, outline="white", width=2, tags="mk")
                cv.create_text(px_, py_, text={"pc": "PC", "r1": "R1", "r2": "R2"}[m["kind"]], fill="white", font=(K.FONT, 8, "bold"), tags="mk")
            elif m["kind"] == "ip":
                cv.create_rectangle(px_ - 9, py_ - 9, px_ + 9, py_ + 9, fill=col, outline="white", width=2, tags="mk")
                cv.create_text(px_, py_, text="IP", fill="white", font=(K.FONT, 7, "bold"), tags="mk")
            else:
                cv.create_oval(px_ - 9, py_ - 9, px_ + 9, py_ + 9, fill=col, outline="white", width=2, tags="mk")
                cv.create_text(px_, py_, text="W" if m["kind"] == "wlan" else "B", fill="white", font=(K.FONT, 8, "bold"), tags="mk")
            cv.create_text(px_, py_ + 23, text=m["label"][:26], fill=C["ink"] if not gone else C["mu"], font=(K.FONT, 9, "bold"), tags="mk")
            if m.get("pin"):
                c = self.cm(m) if m["kind"] in ("ble", "wlan") else self.fixed("pc")
                if c:
                    a0, b0 = self.px(c["x"], c["y"])
                    cv.create_line(a0, b0, px_, py_, fill=mix("#7A5CFF", "#FFFFFF", 0.55), dash=(6, 4), tags="mk")
                cv.create_text(px_ + 12, py_ - 16, text="📌", anchor="w", font=(K.FONT, 11), tags="mk")
            if gone and fd and fd.get("last"):
                lr = self.lastr(fd)
                cv.create_text(px_, py_ + 36, text="zuletzt " + time.strftime("%H:%M", time.localtime(fd["last"])) + (f" · {lr} dBm · {self.dtext(lr, fd['typ'])}" if lr is not None else ""), fill=C["mu"], font=(K.FONT, 8), tags="mk")
            if fd and fd.get("neu"):
                cv.create_oval(px_ - 16, py_ - 16, px_ + 16, py_ + 16, outline=C["warn"], width=3, tags="mk")
                cv.create_text(px_ + 18, py_ - 16, text="NEU", anchor="w", fill=C["warn"], font=(K.FONT, 9, "bold"), tags="mk")
        # WLAN-Netze des eigenen Routers (FRITZ!…): stehen als Kästchen am Router
        nets = [(m, fb.get(m.get("key"))) for m in self.wlan_marks() if not m.get("pin") and self.bound(m)]
        r1 = self.cen("wlan")
        if nets:
            a, b = self.px(r1["x"], r1["y"])
            bw, bh = 176, 46
            right = a + 20 + bw < W - 6
            x0 = a + 20 if right else a - 20 - bw
            y0 = max(4, b - len(nets) * (bh + 3) / 2)
            for i, (m, fd) in enumerate(nets):
                yy = y0 + i * (bh + 3)
                on = bool(fd and fd.get("in_range"))
                col = C["warn"] if (fd or {}).get("neu") else C["blue"] if on else C["mu"]
                kan = str((fd or {}).get("kanal") or m.get("kanal") or "")
                band = "" if not kan.isdigit() else (" · 2,4 GHz" if int(kan) <= 14 else " · 5 GHz")
                lr = self.lastr(fd) if fd else None
                if on:
                    l2 = f"{fd['rssi']} dBm · {self.dtext(fd['rssi'], 'wlan')} vom PC"
                elif fd and fd.get("last"):
                    l2 = "zuletzt " + time.strftime("%H:%M", time.localtime(fd["last"])) + (f" · {lr} dBm · {self.dtext(lr, fd['typ'])}" if lr is not None else "")
                else:
                    l2 = "außer Reichweite"
                cv.create_rectangle(x0, yy, x0 + bw, yy + bh, fill="white", outline=col, width=2, tags="mk")
                cv.create_line(a + (12 if right else -12), b, x0 + (0 if right else bw), yy + bh / 2, fill=mix(col, "#FFFFFF", 0.4), tags="mk")
                cv.create_text(x0 + 6, yy + 9, anchor="w", text=("📶 " if on else "") + (fd or m).get("anzeige", m["label"])[:16] + band, fill=C["ink"] if on else C["mu"], font=(K.FONT, 8, "bold"), tags="mk")
                cv.create_text(x0 + 6, yy + 23, anchor="w", text=l2[:44], fill=C["ok"] if on else C["mu"], font=(K.FONT, 8), tags="mk")
                if on:
                    p_, w_, qc = self.qual(fd["rssi"])
                    cv.create_rectangle(x0 + 6, yy + 34, x0 + 76, yy + 40, fill=C["sky2"], outline="", tags="mk")
                    cv.create_rectangle(x0 + 6, yy + 34, x0 + 6 + 70 * p_ / 100, yy + 40, fill=qc, outline="", tags="mk")
                    cv.create_text(x0 + 82, yy + 37, anchor="w", text=f"Signal {p_} % · {w_}", fill=qc, font=(K.FONT, 8, "bold"), tags="mk")
                self.boxes.append((x0, yy, x0 + bw, yy + bh, m))
        # fehlt der PC- oder Router-Punkt: vorläufige Mitte zeigen und Hinweis geben
        hints = []
        for t in ("ble", "wlan"):
            c = self.cen(t)
            if c["prov"]:
                a, b = self.px(c["x"], c["y"])
                cv.create_rectangle(a - 12, b - 12, a + 12, b + 12, outline=self.RINGCOL[t], dash=(3, 3), width=2, fill="white", tags="mk")
                cv.create_text(a, b, text="PC?" if t == "ble" else "R1?", fill=self.RINGCOL[t], font=(K.FONT, 8, "bold"), tags="mk")
                hints.append("Bluetooth-Radar: links „PC mit Bluetooth-Modul“ ankreuzen und an die richtige Stelle ziehen" if t == "ble" else "WLAN-Radar: links „Router Fritzbox“ ankreuzen und an die richtige Stelle ziehen")
        try:
            cv.tag_raise("mk")
        except tk.TclError:
            pass
        cv.create_text(W - 10, H - 10, anchor="se", text="1 Kästchen = 1 m  ·  nur ungefähre Maße", fill=C["mu"], font=(K.FONT, 9))
        for i, h in enumerate(hints):
            cv.create_text(W / 2, 14 + i * 17, text=h + " (bis dahin: Mitte der Wohnung)", fill=C["warn"], font=(K.FONT, 10, "bold"))
        self.frame(True)
        if self.meas:
            self.meas_draw()

    # ---- Zeichnen (bewegter Teil): echtes Radar mit Nachleuchten
    def rstat(self, t, cfg, el):
        nm = self.RNAME[t]
        if not cfg.get(t, True):
            return f"{nm}: Suche aus (Einstellung)"
        if el < SWEEP:
            return f"{nm}: Suchlauf – dreht"
        if not cfg.get("auto", True):
            return f"{nm}: ruht · automatische Suche aus"
        nx = max(0, int(cfg.get("intervall", 30) - (time.time() - self.last_scan_local[t])))
        return f"{nm}: ruht · nächster Suchlauf in ca. {nx} s"

    def frame(self, force=False):
        """Bewegter Teil: zwei echte Radare mit Nachleuchten – Bluetooth um den PC, WLAN um den Router, jedes mit eigenem Suchlauf."""
        cv = self.cv
        now = time.time()
        els = {t: now - (self.sweep0[t] or 0) for t in ("ble", "wlan")}
        if not force and min(els.values()) > SWEEP + 4.5 and not self.found and not self.has_neu and int(now) == self._sec:
            return                                      # Ruhe zwischen den Suchläufen: nur einmal pro Sekunde (Zähler) neu zeichnen
        self._sec = int(now)
        cv.delete("dyn")
        if not self.radar.get():
            return
        cfg = (self.app.D.get("funk") or {}).get("cfg") or {}
        W, H = cv.winfo_width(), cv.winfo_height()
        for i, t in enumerate(("ble", "wlan")):
            cv.create_text(10, H - 10 - i * 16, anchor="sw", text="◎ " + self.rstat(t, cfg, els[t]), fill=C["blue2"] if t == "ble" else self.GRID["wlan"][1], font=(K.FONT, 9, "bold"), tags="dyn")
        s, ox, oy = self.geo()
        fb = self.funk_by()
        cens = {t: self.cen(t) for t in ("ble", "wlan")}
        pxc = {t: self.px(cens[t]["x"], cens[t]["y"]) for t in cens}
        Rs = {t: self.rmax(cens[t]) * s for t in cens}
        beams = [t for t in cens if els[t] < SWEEP]
        if beams:                                                    # Strahlen mit Nachleuchten: je aelter, desto blasser
            try:
                from PIL import Image, ImageDraw, ImageTk
                k = 2
                w, h = max(W // k, 2), max(H // k, 2)
                im = Image.new("RGBA", (w, h), (0, 0, 0, 0))
                dr = ImageDraw.Draw(im)
                n = 46
                for t in beams:
                    ang = (els[t] / SWEEP) * 360                      # genau eine Umdrehung pro Suchlauf, danach Ruhe
                    cx, cy, rr = pxc[t][0] / k, pxc[t][1] / k, Rs[t] / k
                    r_, g_, b_ = self.BEAM[t]
                    for i in range(n, 0, -1):
                        tt = 1 - i / n
                        dr.pieslice((cx - rr, cy - rr, cx + rr, cy + rr), ang - i * 1.8 - 1.8, ang - i * 1.8 + 0.2, fill=(r_, g_, b_, int(110 * tt ** 1.7)))
                im = im.resize((W, H))
                self.ph = ImageTk.PhotoImage(im)
                cv.create_image(0, 0, anchor="nw", image=self.ph, tags="dyn")
            except Exception:
                pass
        for t in ("ble", "wlan"):                                    # Ringe mit Beschriftung, Strahl, Mittelpunkt
            a, b = pxc[t]
            R = Rs[t]
            far = R / s - 0.6
            step = 1 if far < 7 else 2
            gcol, tcol, ocol = self.GRID[t]
            for i in range(1, int(far / step) + 2):
                rr = i * step * s
                if rr > R + 2:
                    break
                cv.create_oval(a - rr, b - rr, a + rr, b + rr, outline=gcol, tags="dyn")
                cv.create_text(a + 4, (b - rr + 8) if t == "ble" else (b + rr - 8), anchor="w", text=f"{i * step} m", fill=tcol, font=(K.FONT, 8), tags="dyn")
            cv.create_oval(a - R, b - R, a + R, b + R, outline=ocol, width=2, tags="dyn")
            if els[t] < SWEEP:
                ra = math.radians((els[t] / SWEEP) * 360)
                cv.create_line(a, b, a + math.cos(ra) * R, b + math.sin(ra) * R, fill="#2F6BFF" if t == "ble" else "#F59E0B", width=2, tags="dyn")
            cv.create_oval(a - 3, b - 3, a + 3, b + 3, fill="#2F6BFF" if t == "ble" else "#F59E0B", outline="", tags="dyn")
        # Treffer: leuchten auf, wenn der Strahl sie ueberstreicht, und verblassen danach
        for m in self.plan["marks"]:
            fd = fb.get(m.get("key"))
            if not self.free(m) or not (fd and fd.get("in_range")):
                continue
            mx, my = self.mpos(m, fd)
            if mx is None:
                continue
            t = self.ftyp(m)
            a, b = pxc[t]
            x_, y_ = self.px(mx, my)
            th = math.degrees(math.atan2(y_ - b, x_ - a)) % 360
            ts = els[t] - th / 360 * SWEEP                            # Sekunden, seit der Strahl das Geraet traf
            lit = 0.0 if ts < 0 else max(0.0, 1 - ts / 4.0) ** 1.6
            rad = 9 + 16 * min(max(ts, 0) / 1.5, 1)
            base = self.RINGCOL[t]
            cv.create_oval(x_ - rad, y_ - rad, x_ + rad, y_ + rad, outline=mix("#FFFFFF", base, lit * 0.9), width=2, tags="dyn")
            cv.create_oval(x_ - 5, y_ - 5, x_ + 5, y_ + 5, fill=mix("#FFFFFF", base, 0.25 + 0.75 * lit), outline="", tags="dyn")
        # frisch gefundene Geraete: Ping-Welle
        for key, t0 in list(self.found.items()):
            age = now - t0
            if age > 2.2:
                self.found.pop(key, None)
                continue
            m = next((q for q in self.plan["marks"] if q.get("key") == key), None)
            if not m or not self.free(m):
                continue
            mx, my = self.mpos(m, fb.get(key))
            if mx is None:
                continue
            a, b = pxc[self.ftyp(m)]
            x_, y_ = self.px(mx, my)
            f = age / 2.2
            base = self.RINGCOL[self.ftyp(m)]
            cv.create_oval(x_ - 8 - 46 * f, y_ - 8 - 46 * f, x_ + 8 + 46 * f, y_ + 8 + 46 * f, outline=mix(base, "#FFFFFF", f), width=3, tags="dyn")
            cv.create_line(a, b, x_, y_, fill=mix(base, "#FFFFFF", min(1, f * 1.3)), dash=(2, 4), tags="dyn")
        self.blink_neu(fb)
        try:
            cv.tag_lower("dyn", "mk")
        except tk.TclError:
            pass

    def blink_neu(self, fb):
        """Neue Geräte blinken orange, bis sie als „gesehen“ bestätigt sind – auch wenn sie nicht mehr da sind (dann an der zuletzt bekannten Stelle)."""
        if int(time.time() * 2) % 2:
            return
        for m in self.plan["marks"]:
            fd = fb.get(m.get("key"))
            if not fd or not fd.get("neu"):
                continue
            if m["kind"] == "wlan" and not m.get("pin") and self.bound(m):
                for x0, y0, x1, y1, q in self.boxes:
                    if q is m:
                        self.cv.create_rectangle(x0 - 3, y0 - 3, x1 + 3, y1 + 3, outline=C["warn"], width=4, tags="dyn")
            else:
                mx, my = self.mpos(m, fd)
                if mx is not None:
                    x_, y_ = self.px(mx, my)
                    self.cv.create_oval(x_ - 20, y_ - 20, x_ + 20, y_ + 20, outline=C["warn"], width=4, tags="dyn")

    # ---- Treffer suchen
    def hit_mark(self, e):
        for m in reversed(self.plan["marks"]):
            if m["kind"] == "wlan" and not m.get("pin") and self.bound(m):
                continue
            x, y = self.mpos(m, self.funk_by().get(m.get("key")))
            if x is None:
                continue
            x, y = self.px(x, y)
            if abs(e.x - x) < 15 and abs(e.y - y) < 15:
                return m
        for x0, y0, x1, y1, m in self.boxes:
            if x0 <= e.x <= x1 and y0 <= e.y <= y1:
                return m

    def hit_room(self, e):
        mx, my = self.mt(e.x, e.y)
        for r in reversed(self.plan["rooms"]):
            if r["x"] <= mx <= r["x"] + r["w"] and r["y"] <= my <= r["y"] + r["h"]:
                return r

    def hit_door(self, e):
        for d in self.plan["doors"]:
            x, y = self.px(d["x"], d["y"])
            if abs(e.x - x) < 24 and abs(e.y - y) < 24:
                return d

    def show_info(self, m):
        fd = self.funk_by().get(m.get("key"))
        if m["kind"] in ("ble", "wlan") and fd:
            typ = "WLAN" if m["kind"] == "wlan" else "Bluetooth"
            if fd.get("in_range"):
                p_, w_, _ = self.qual(fd["rssi"])
                t = f"{m['label']}\n{typ} · {fd['rssi']} dBm · {self.dtext(fd['rssi'], fd['typ'])} vom {self.ref(m)}\nSignalqualität {p_} % ({w_}) – daraus wird die Reichweite berechnet"
                if self.free(m) and "ang" in m:
                    t += f"\nGeschätzte Richtung: {compass(m['ang'])}" + " (aus dem Grundriss geschätzt, neu bei jedem Suchlauf)"
                if m["kind"] == "wlan" and not m.get("pin"):
                    t += "\nGeht vom Fritzbox-Router aus" if self.bound(m) else "\nFreilaufend auf dem WLAN-Radar um den Router – bewegt sich mit jedem Suchlauf"
            else:
                lr = self.lastr(fd)
                t = f"{m['label']}\n{typ} · außer Reichweite" + (" · zuletzt gesehen " + time.strftime("%d.%m. %H:%M", time.localtime(fd["last"])) if fd.get("last") else "")
                if lr is not None:
                    p_, w_, _ = self.qual(lr)
                    t += f"\nLetzte Signalstärke {lr} dBm ({p_} %, {w_}) → {self.dtext(lr, fd['typ'])} vom {self.ref(m)}\nSteht auf der Karte dort, wo es zuletzt gemessen wurde"
            t += f"\nMAC {fd.get('mac', '')}" + (f" · {fd['vendor']}" if fd.get("vendor") else "") + (f" · Kanal {fd['kanal']}" if fd.get("kanal") else "")
            if fd.get("neu"):
                t = "★ NEU GEFUNDEN\n" + t
            if m.get("pin"):
                t += "\n📌 angepinnt – fester Wegpunkt"
            elif self.ncal.get(fd["typ"]):
                t += f"\nEntfernung abgeglichen mit {self.ncal[fd['typ']]} angepinnten Gerät(en), Faktor {self.calib[fd['typ']]:.2f}"
        else:
            t = m["label"] + ("" if m["kind"] != "ip" else "  ·  " + str(m.get("key")))
        self.info.configure(text=t)
        self.sigbar.pack_forget()
        self.sigtxt.pack_forget()
        if fd and m["kind"] in ("ble", "wlan"):
            lr = fd["rssi"] if fd.get("in_range") and fd.get("rssi") is not None else self.lastr(fd)
            if lr is not None:
                self.sigbar.set(lr, gone=not fd.get("in_range"))
                self.sigtxt.configure(text=("" if fd.get("in_range") else "zuletzt ") + f"{lr} dBm  ·  links schlecht → rechts gut")
                self.sigbar.pack(padx=14, pady=(0, 2), anchor="w", before=self.act_fr)
                self.sigtxt.pack(fill="x", padx=14, pady=(0, 4), before=self.act_fr)
        for w in self.act_fr.winfo_children():
            w.destroy()
        if fd:
            do = lambda a, w=None, rm=False: self.funk_do(fd, a, w, rm)
            if fd.get("neu"):
                button(self.act_fr, "✓ Gesehen", lambda: do("ack"), "soft", height=30).pack(fill="x", pady=2)
            if fd.get("watch"):
                button(self.act_fr, "Nicht mehr überwachen", lambda: do("watch", False), "soft", height=30).pack(fill="x", pady=2)
            else:
                button(self.act_fr, "👁 Überwachen", lambda: do("watch", True), "primary", height=30).pack(fill="x", pady=2)
            if fd.get("in_range"):
                button(self.act_fr, "📏 Einmessen (Standort anklicken)", lambda: self.meas_start(fd["key"]), "primary", height=30).pack(fill="x", pady=2)
            button(self.act_fr, "📌 Pin lösen" if m.get("pin") else "📌 Anpinnen (Wegpunkt)", lambda: self.pin_toggle(fd["key"]), "soft", height=30).pack(fill="x", pady=2)
            button(self.act_fr, "🗑 Verwerfen", lambda: do("vergessen", None, True), "danger", height=30).pack(fill="x", pady=2)

    def wmenu(self, d, e):
        """Rechtsklick in der Beobachtet-Liste: dasselbe Menü wie auf der Karte."""
        m = next((q for q in self.plan["marks"] if q.get("key") == d["key"]), None)
        if m is None:
            self.focus_funk(d)
            m = next((q for q in self.plan["marks"] if q.get("key") == d["key"]), None)
        if m:
            self.show_info(m)
            self.ctx_menu(m, e)

    @staticmethod
    def qual(rssi):
        """Signalqualität: Prozent, Wort und Farbe (-100 dBm = 0 %, -40 dBm = 100 %)."""
        p = funk.staerke_prozent(rssi)
        w, col = ("sehr gut", C["ok"]) if p >= 80 else ("gut", C["ok"]) if p >= 60 else ("mäßig", C["warn"]) if p >= 40 else ("schwach", C["bad"])
        return p, w, col

    def dtext(self, rssi, typ):
        """Entfernung als Text, mit dem Abgleichfaktor der angepinnten Geräte."""
        if rssi is None:
            return "unbekannt"
        d = funk.schaetze_entfernung(rssi, typ) * self.calib.get(typ, 1.0)
        return "< 1 m" if d < 1 else (f"ca. {d:.1f} m".replace(".", ",") if d < 10 else f"ca. {d:.0f} m")

    def pin_toggle(self, key):
        m = next((q for q in self.plan["marks"] if q.get("key") == key), None)
        fd = self.funk_by().get(key)
        if not m:
            if not fd:
                return
            self.focus_funk(fd)
            m = next((q for q in self.plan["marks"] if q.get("key") == key), None)
            if not m:
                return
        if m.get("pin"):
            m.pop("pin", None)
            if m["kind"] in ("ble", "wlan"):
                m.pop("x", None)
                m.pop("y", None)
                m.pop("ang", None)
                m.pop("da", None)
            self.app.toast("Pin gelöst – das Gerät wird wieder vom Radar geschätzt")
        else:
            x, y = self.mpos(m, fd)
            if x is None:
                r1 = self.fixed("r1")
                x, y = (r1["x"] + 1.2, r1["y"] + 1.0) if r1 else self.center()
            m["x"], m["y"], m["pin"] = round(x, 2), round(y, 2), True
            self.app.toast("Angepinnt – ziehe es an die richtige Stelle. Es dient dem Radar als Wegpunkt.")
        self.wsig = None
        self.save()
        self.calibrate()
        self.draw()

    def calibrate(self):
        """Angepinnte Geräte haben eine bekannte Position: aus Abstand zum Radar-Mittelpunkt (PC bzw. Router) und gemessenem Signal wird je Funkart (WLAN / Bluetooth) ein Faktor für alle anderen Entfernungen."""
        fb = self.funk_by()
        r = {"ble": [], "wlan": []}
        for m in self.plan["marks"]:
            fd = fb.get(m.get("key"))
            if m.get("pin") and m["kind"] in r and m.get("x") is not None and fd and fd.get("in_range") and fd.get("rssi") is not None:
                c = self.cen(m["kind"])
                if c["prov"]:
                    continue
                est = funk.schaetze_entfernung(fd["rssi"], fd["typ"])
                tru = math.hypot(m["x"] - c["x"], m["y"] - c["y"])
                if est and tru > 0.3:
                    r[m["kind"]].append(tru / est)
        for k, v in r.items():
            v.sort()
            self.ncal[k] = len(v)
            self.calib[k] = max(0.4, min(2.5, v[len(v) // 2])) if v else 1.0

    def funk_do(self, fd, a, w=None, rm=False):
        self.app.funk_act(a, fd["key"], w)
        if rm:
            for q in [q for q in self.plan["marks"] if q.get("key") == fd["key"]]:
                self.plan["marks"].remove(q)
            self.sync_ticks()
            self.wsig = None
            self.fkeys = None
            self.save()
            self.info.configure(text="Verworfen – das Gerät erscheint erst wieder, wenn es neu gefunden wird.")
            for w_ in self.act_fr.winfo_children():
                w_.destroy()
            self.draw()
        self.app.poke.set()

    def ctx_menu(self, m, e):
        fd = self.funk_by().get(m.get("key"))
        mn = tk.Menu(self, tearoff=0, font=(K.FONT, 11))
        mn.add_command(label="ℹ  Info anzeigen", command=lambda: self.show_info(m))
        if fd:
            mn.add_separator()
            if fd.get("neu"):
                mn.add_command(label="✓  Gesehen", command=lambda: self.funk_do(fd, "ack"))
            if fd.get("watch"):
                mn.add_command(label="Nicht mehr überwachen", command=lambda: self.funk_do(fd, "watch", False))
            else:
                mn.add_command(label="👁  Überwachen", command=lambda: self.funk_do(fd, "watch", True))
            if fd.get("in_range"):
                mn.add_command(label="📏  Einmessen (Standort anklicken)", command=lambda: self.meas_start(fd["key"]))
            if m["kind"] == "wlan" and not m.get("pin"):
                mn.add_command(label=("Frei bewegen statt am Router" if self.bound(m) else "Vom Router ausgehend anzeigen"), command=lambda: self.toggle_bound(m))
            mn.add_command(label=("📌  Pin lösen" if m.get("pin") else "📌  Anpinnen (fester Wegpunkt)"), command=lambda: self.pin_toggle(fd["key"]))
            mn.add_command(label="🗑  Verwerfen", command=lambda: self.funk_do(fd, "vergessen", None, True))
        mn.add_separator()
        mn.add_command(label="Von der Karte nehmen", command=lambda: self.unmark(m))
        try:
            mn.tk_popup(e.x_root, e.y_root)
        finally:
            mn.grab_release()

    def unmark(self, m):
        if m in self.plan["marks"]:
            self.plan["marks"].remove(m)
        self.sync_ticks()
        self.wsig = None
        self.save()
        self.draw()

    # ---- Maus
    def down(self, e):
        md = self.mode.get()
        self.drag = None
        if self.meas:
            return self.meas_place(e)
        if md == "Markieren":
            m = self.hit_mark(e)
            if m:
                self.show_info(m)
                if m["kind"] != "wlan" or m.get("pin") or not self.bound(m):
                    self.drag = ("mark", m)
            else:
                self.pan_start(e)                       # auf leerer Fläche ziehen = Karte verschieben
        elif md == "Zimmer":
            r = self.hit_room(e)
            mx, my = self.mt(e.x, e.y)
            if r:
                self.drag = ("room", r, mx - r["x"], my - r["y"])
            else:
                nr = {"n": "Zimmer", "x": self.snap(mx), "y": self.snap(my), "w": 0.5, "h": 0.5}
                self.plan["rooms"].append(nr)
                self.drag = ("new", nr, nr["x"], nr["y"])
        else:
            d = self.hit_door(e)
            if d:
                d["o"] = "v" if d["o"] == "h" else "h"
            else:
                mx, my = self.mt(e.x, e.y)
                self.plan["doors"].append({"x": self.snap(mx, 0.1), "y": self.snap(my, 0.1), "o": "h"})
            self.save()
            self.draw()

    def move(self, e):
        if not self.drag:
            return
        if self.drag[0] == "pan":
            return self.pan_move(e)
        mx, my = self.mt(e.x, e.y)
        k = self.drag[0]
        if k == "mark":
            m = self.drag[1]
            if self.free(m):
                pc = self.cm(m)
                m["ang"] = m["da"] = math.degrees(math.atan2(my - pc["y"], mx - pc["x"])) % 360     # nur die Richtung, die Entfernung kommt vom Signal
            else:
                m["x"], m["y"] = round(mx, 2), round(my, 2)
        elif k == "room":
            r = self.drag[1]
            r["x"], r["y"] = max(0, self.snap(mx - self.drag[2])), max(0, self.snap(my - self.drag[3]))
        elif k == "new":
            r = self.drag[1]
            r["w"], r["h"] = max(0.5, self.snap(mx - self.drag[2])), max(0.5, self.snap(my - self.drag[3]))
        self.draw()

    def up(self, e):
        if self.drag and self.drag[0] == "pan":
            self.drag = None
            return
        if self.drag:
            if self.drag[0] == "new":
                self.edit_room(self.drag[1])
            self.save()
            if self.drag[0] == "mark":
                self.show_info(self.drag[1])
        self.drag = None
        self.draw()

    def rclick(self, e):
        if self.meas:
            return self.meas_cancel()
        md = self.mode.get()
        if md == "Markieren":
            m = self.hit_mark(e)
            if m:
                self.show_info(m)
                self.ctx_menu(m, e)
            return
        elif md == "Zimmer":
            r = self.hit_room(e)
            if r and messagebox.askyesno("Zimmer löschen", f"„{r['n']}“ löschen?"):
                self.plan["rooms"].remove(r)
        else:
            d = self.hit_door(e)
            if d:
                self.plan["doors"].remove(d)
        self.save()
        self.draw()

    def dbl(self, e):
        if self.mode.get() == "Zimmer":
            r = self.hit_room(e)
            if r:
                self.edit_room(r)

    def edit_room(self, r):
        dlg = ctk.CTkInputDialog(text="Name, Breite, Höhe in Metern (z. B.  Küche, 3.2, 2.8):", title="Zimmer")
        v = dlg.get_input()
        if not v:
            return
        parts = [p.strip() for p in v.replace(";", ",").split(",")]
        try:
            if parts[0]:
                r["n"] = parts[0][:30]
            if len(parts) >= 3:
                r["w"], r["h"] = max(0.5, float(parts[1].replace(",", "."))), max(0.5, float(parts[2].replace(",", ".")))
        except ValueError:
            self.app.toast("Bitte so eingeben:  Name, Breite, Höhe  (Zahlen mit Punkt)", True)
        self.save()
        self.draw()

    # ---- Markierungen auswaehlen
    def center(self):
        rs = self.plan["rooms"]
        if not rs:
            return 2.0, 2.0
        return (min(r["x"] for r in rs) + max(r["x"] + r["w"] for r in rs)) / 2, (min(r["y"] for r in rs) + max(r["y"] + r["h"] for r in rs)) / 2

    def tick(self, key, kind, label_, typ=None, silent=False):
        on = self.sel[key].get() if key in self.sel else True
        have = [m for m in self.plan["marks"] if m.get("key") == key or (kind == "fest" and m["kind"] == key)]
        if on and not have:
            k = key if kind == "fest" else typ
            cx, cy = self.center()
            n = len(self.plan["marks"])
            mk = {"kind": k, "key": key, "label": label_}
            if k in ("pc", "r1", "r2", "ip"):
                mk.update(x=round(cx + (n % 5 - 2) * 1.5, 2), y=round(cy + (n // 5) * 0.9 - 0.6, 2))
            self.plan["marks"].append(mk)
            if not silent:
                self.found[key] = time.time()
        elif not on:
            for m in have:
                self.plan["marks"].remove(m)
        self.wsig = None
        self.save()
        self.draw()

    def focus_funk(self, d):
        v = self.sel.get(d["key"])
        if v is None:
            v = self.sel[d["key"]] = tk.BooleanVar()
        v.set(True)
        if not any(m.get("key") == d["key"] for m in self.plan["marks"]):
            self.tick(d["key"], "funk", d["anzeige"], "wlan" if d["typ"] == "wlan" else "ble")
        self.fkeys = None
        self.refresh()

    def sync_ticks(self):
        have = {m.get("key") for m in self.plan["marks"]} | {m["kind"] for m in self.plan["marks"]}
        for k, v in self.sel.items():
            v.set(k in have)

    def clear_marks(self):
        self.plan["marks"] = []
        self.sync_ticks()
        self.save()
        self.draw()

    def load_vorlage(self, v):
        if v not in WOHN_VORLAGEN:
            return
        if self.plan["rooms"] and not messagebox.askyesno("Vorlage laden", "Der jetzige Grundriss wird ersetzt (Markierungen bleiben). Weiter?"):
            self.vorl.set("Vorlage laden …")
            return
        t = json.loads(json.dumps(WOHN_VORLAGEN[v]))
        self.plan["rooms"], self.plan["doors"] = t["rooms"], t["doors"]
        self.vorl.set("Vorlage laden …")
        self.save()
        self.draw()

    def reset_plan(self):
        if messagebox.askyesno("Zurücksetzen", "Grundriss und alle Markierungen auf die Vorlage zurücksetzen?"):
            self.plan = json.loads(json.dumps(WOHN_DEFAULT))
            self.sync_ticks()
            self.save()
            self.draw()

    # ---- Daten kommen herein
    def auto_watch(self, devs):
        """Beobachtete Funk-Geraete erscheinen von selbst auf dem Plan, nicht mehr beobachtete (automatische) verschwinden wieder."""
        changed = False
        have = {m.get("key"): m for m in self.plan["marks"]}
        for d in devs:
            if (d.get("watch") or d.get("neu")) and d["key"] not in have:
                self.plan["marks"].append({"kind": "wlan" if d["typ"] == "wlan" else "ble", "key": d["key"], "label": d["anzeige"], "auto": True})
                changed = True
        loaded = (self.app.D.get("funk") or {}).get("dev") is not None
        for k, m in list(have.items()):
            d = next((x for x in devs if x["key"] == k), None)
            if m.get("auto") and d is not None and not d.get("watch") and not d.get("neu"):
                self.plan["marks"].remove(m)
                changed = True
            elif d is not None and d.get("anzeige") and m.get("label") != d["anzeige"] and m.get("kind") in ("ble", "wlan"):
                m["label"] = d["anzeige"]            # Name aktuell halten (z. B. Hersteller statt "ohne Namen")
                changed = True
            elif loaded and d is None and m.get("kind") in ("ble", "wlan") and k and not m.get("pin"):
                self.plan["marks"].remove(m)         # Geraet wurde aus der Liste geleert: auch vom Radar entfernen
                changed = True
        if changed:
            self.sync_ticks()
            self.save_local_only()
            self.wsig = None
        return changed

    LGRE = re.compile(r"(?<![a-z])lg(?![a-z])|webos", re.I)

    def lg_fix(self):
        """Der LG-TV steht fest: er wird beim ersten Erscheinen automatisch angepinnt (dann an den echten Platz ziehen – daran gleicht das Radar ab). Alles andere Bluetooth läuft frei."""
        fb = self.funk_by()
        ch = False
        for m in self.plan["marks"]:
            if m["kind"] != "ble" or m.get("pin") or m.get("lgdone") or not self.LGRE.search(m.get("label") or ""):
                continue
            x, y = self.mpos(m, fb.get(m.get("key")))
            if x is None:
                continue
            m["x"], m["y"], m["pin"], m["lgdone"] = round(x, 2), round(y, 2), True, True
            m.pop("ang", None)
            m.pop("da", None)
            ch = True
            self.app.toast("LG-TV ist ein fester Punkt – ziehe ihn an seinen echten Platz, daran gleicht das Radar alle Entfernungen ab")
        if ch:
            self.wsig = None
            self.save_local_only()

    def refresh(self):
        F = self.app.D.get("funk") or {}
        devs = sorted(F.get("dev") or [], key=lambda d: (not d["in_range"], -(d["rssi"] if d["rssi"] is not None else -999)))
        self.auto_watch(devs)
        self.lg_fix()
        self.calibrate()
        self.has_neu = any(d.get("neu") and any(m.get("key") == d["key"] for m in self.plan["marks"]) for d in devs)
        qs = F.get("quellen") or {}
        for t_ in ("ble", "wlan"):                                   # jede Funkart hat ihren eigenen Suchlauf und ihr eigenes Radar
            qt = max([q.get("zeit", 0) for q in qs.values() if t_ in (q.get("arten") or [])] + [0])
            if self.scan_t[t_] is not None and qt > self.scan_t[t_]:
                self.sweep0[t_] = time.time()                        # neuer Suchlauf -> dieses Radar dreht eine Runde
                self.last_scan_local[t_] = time.time()
                self.retarget(t_)
            self.scan_t[t_] = max(self.scan_t[t_] or 0, qt)
        now_in = {d["key"] for d in devs if d["in_range"]}
        if self.seen is not None:
            for k in now_in - self.seen:                            # neu gefunden -> Ping
                if any(m.get("key") == k for m in self.plan["marks"]):
                    self.found[k] = time.time()
        self.seen = now_in
        keys = [(d["key"], d["anzeige"], d["in_range"]) for d in devs]
        if keys != self.fkeys:
            self.fkeys = keys
            for w in self.fl.winfo_children():
                w.destroy()
            have = {m.get("key") for m in self.plan["marks"]}
            for d in devs[:80]:
                v = self.sel.get(d["key"]) or tk.BooleanVar()
                self.sel[d["key"]] = v
                v.set(d["key"] in have)
                t = ("WLAN  " if d["typ"] == "wlan" else "BT  ") + d["anzeige"][:26] + ("" if d["in_range"] else "  (weg)")
                ctk.CTkCheckBox(self.fl, text=t, variable=v, font=font(11), text_color=C["ink"] if d["in_range"] else C["mu"], fg_color=C["blue"],
                                command=lambda d=d: self.tick(d["key"], "funk", d["anzeige"], "wlan" if d["typ"] == "wlan" else "ble")).pack(anchor="w", pady=2)
            if not devs:
                label(self.fl, "Noch nichts gefunden – unter „Funk-Umgebung“ suchen.", 11, color=C["mu"], anchor="w", wraplength=220).pack(fill="x")
        self.watchlist(devs)
        self.draw()

    # ---- Beobachtet-Liste (rechts, immer sichtbar)
    def gone_txt(self, d, kurz=False):
        """Gerät nicht in Reichweite: wann zuletzt, mit welchem Signal und wie weit es damals ca. weg war."""
        lr = self.lastr(d)
        if kurz:
            return ("zuletzt " + time.strftime("%H:%M", time.localtime(d["last"])) if d.get("last") else "außer Reichweite") + (f" · {self.dtext(lr, d['typ'])}" if lr is not None else "")
        t = "außer Reichweite"
        if d.get("last"):
            t += " · zuletzt " + time.strftime("%H:%M", time.localtime(d["last"]))
        if lr is not None:
            t += f"\n{lr} dBm · {self.dtext(lr, d['typ'])} (letzte Messung)"
        return t

    def watchlist(self, devs):
        ipd = (self.app.D.get("state") or {}).get("devices", [])
        pinned_keys = {m.get("key") for m in self.plan["marks"] if m.get("pin") and m.get("key")}
        pf = [d for d in devs if d["key"] in pinned_keys]                                  # angepinnt / feste Geräte
        nf = [d for d in devs if d.get("neu") and d["key"] not in pinned_keys]              # neu gefunden
        wf = [d for d in devs if d.get("watch") and not d.get("neu") and d["key"] not in pinned_keys]   # überwacht
        sig = (tuple(d["key"] for d in nf), tuple(d["key"] for d in pf), tuple(bool(m.get("pin")) for m in self.plan["marks"]), tuple((d["key"], d["in_range"], (self.lastr(d) or -100) // 4, int(d.get("last", 0)) // 60) for d in pf + wf), tuple((d["ip"], d["status"]) for d in ipd), tuple(m.get("key") for m in self.plan["marks"]))
        if sig == self.wsig:
            return
        self.wsig = sig
        for w in self.wl.winfo_children():
            w.destroy()
        on_plan = {m.get("key") for m in self.plan["marks"]}
        if nf:
            label(self.wl, f"Neu gefunden ({len(nf)})", 12, "bold", C["warn"], anchor="w").pack(fill="x", padx=8, pady=(4, 2))
            for d in nf[:12]:
                r = ctk.CTkFrame(self.wl, fg_color=C["warnbg"], corner_radius=10)
                r.pack(fill="x", padx=4, pady=2)
                n = label(r, ("WLAN  " if d["typ"] == "wlan" else "BT  ") + d["anzeige"][:20], 11, "bold", anchor="w")
                n.pack(fill="x", padx=8, pady=(5, 0))
                sub = label(r, (self.dtext(d["rssi"], d["typ"]) + (" vom PC" if d["typ"] == "ble" else " vom Router")) if d["in_range"] else self.gone_txt(d, True), 10, color=C["mu"], anchor="w", wraplength=120, justify="left")
                sub.pack(side="left", padx=8, pady=(0, 5))
                button(r, "Gesehen", lambda d=d: self.app.funk_act("ack", d["key"]), "soft", height=22, width=70).pack(side="right", padx=6, pady=(0, 5))
                for w in (r, n):
                    w.bind("<Button-1>", lambda e, d=d: self.focus_funk(d))

        def funk_rows(title, lst, leer, titelcol):
            label(self.wl, f"{title} ({len(lst)})", 12, "bold", titelcol, anchor="w").pack(fill="x", padx=8, pady=(8, 2))
            if not lst:
                label(self.wl, leer, 10, color=C["mu"], anchor="w", wraplength=196, justify="left").pack(fill="x", padx=8)
            for d in lst:
                r = ctk.CTkFrame(self.wl, fg_color="white" if d["key"] not in on_plan else C["sky"], corner_radius=10)
                r.pack(fill="x", padx=4, pady=2)
                t = "WLAN" if d["typ"] == "wlan" else "BT"
                n = label(r, f"{t}  {d['anzeige'][:20]}", 11, "bold", anchor="w")
                n.pack(fill="x", padx=8, pady=(5, 0))
                sub = label(r, (self.dtext(d["rssi"], d["typ"]) + f" · {self.qual(d['rssi'])[0]} % {self.qual(d['rssi'])[1]}") if d["in_range"] else self.gone_txt(d), 10, color=C["ok"] if d["in_range"] else C["mu"], anchor="w", wraplength=150, justify="left")
                sub.pack(fill="x", padx=8, pady=(0, 5))
                pm = next((q for q in self.plan["marks"] if q.get("key") == d["key"]), None)
                button(r, "📌" if pm and pm.get("pin") else "📍", lambda d=d: self.pin_toggle(d["key"]), "soft", height=24, width=34).place(relx=1.0, rely=0.5, x=-6, anchor="e")
                for w in (r, n, sub):
                    w.bind("<Button-1>", lambda e, d=d: self.focus_funk(d))
                    w.bind("<Button-3>", lambda e, d=d: self.wmenu(d, e))
        funk_rows("Überwacht", wf, "Noch keins überwacht – unter „Funk-Umgebung“ das Auge/Stern setzen.", C["blue2"])
        funk_rows("Angepinnt / feste Geräte", pf, "Noch nichts angepinnt – 📍 antippen, dann ist das Gerät fest.", C["blue2"])
        label(self.wl, f"Geräte ({len(ipd)})", 12, "bold", C["blue2"], anchor="w").pack(fill="x", padx=8, pady=(10, 2))
        for d in sorted(ipd, key=lambda d: (d["status"] != "AUS", dev_name(d).lower())):
            r = ctk.CTkFrame(self.wl, fg_color="white" if d["ip"] not in on_plan else C["sky"], corner_radius=10)
            r.pack(fill="x", padx=4, pady=2)
            dot = ctk.CTkFrame(r, width=10, height=10, corner_radius=5, fg_color=C["ok"] if d["status"] == "EIN" else C["bad"] if d["status"] == "AUS" else C["mu"])
            dot.pack(side="left", padx=(8, 4), pady=8)
            col = ctk.CTkFrame(r, fg_color="transparent")
            col.pack(side="left", fill="x", expand=True, pady=3)
            n = label(col, dev_name(d)[:20], 11, "bold", anchor="w")
            n.pack(fill="x")
            sub = label(col, d["ip"], 10, color=C["mu"], anchor="w")
            sub.pack(fill="x")
            for w in (r, n, sub, col):
                w.bind("<Button-1>", lambda e, d=d: self.toggle_ip(d))

    def toggle_ip(self, d):
        have = next((m for m in self.plan["marks"] if m.get("key") == d["ip"]), None)
        if have:
            self.plan["marks"].remove(have)
        else:
            cx, cy = self.center()
            n = len(self.plan["marks"])
            self.plan["marks"].append({"kind": "ip", "key": d["ip"], "label": dev_name(d), "x": round(cx + (n % 5 - 2) * 1.5, 2), "y": round(cy + (n // 5) * 0.9 - 0.6, 2)})
        self.wsig = None
        self.save()
        self.watchlist((self.app.D.get("funk") or {}).get("dev") or [])
        self.draw()


# ---------------------------------------------------------------- Seite: Toene & Prioritaet
class SoundPicker(ctk.CTkFrame):
    """Auswahlfeld fuer einen Ton + Probehoer-Knopf."""

    def __init__(self, master, app, value, on_change, extra=(), width=210, resolve=None):
        super().__init__(master, fg_color="transparent")
        self.app, self.on_change, self.resolve = app, on_change, resolve or (lambda v: v)
        self.items = list(extra) + sounds.library(app.gui["custom_sounds"])
        self.l2id = {lab: i for i, lab in self.items}
        self.id2l = {i: lab for i, lab in self.items}
        self.menu = optmenu(self, [lab for _, lab in self.items], self._chg, width)
        self.menu.pack(side="left")
        button(self, "▶", self._play, "soft", width=36, height=32).pack(side="left", padx=(6, 0))
        self.value = None
        self.set(value)

    def set(self, value):
        if value != self.value:
            self.value = value
            self.menu.set(self.id2l.get(value, sounds.label(value)))

    def _chg(self, lab):
        self.value = self.l2id[lab]
        self.on_change(self.value)

    def _play(self):
        if not sounds.play(self.resolve(self.value)):
            self.app.toast("Kein Ton ausgewählt" if not self.resolve(self.value) else "Ton konnte hier nicht abgespielt werden", not self.resolve(self.value) is None and False)


class DevPrioRow(ctk.CTkFrame):
    def __init__(self, master, d, app, page):
        super().__init__(master, fg_color="white", corner_radius=14, border_width=1, border_color=C["line"])
        self.app, self.ip, self.page, self.cur = app, d["ip"], page, {}
        self.grid_columnconfigure(0, weight=1)
        top = ctk.CTkFrame(self, fg_color="transparent")
        top.grid(row=0, column=0, sticky="ew", padx=16, pady=(12, 4))
        self.dot = PulseDot(top, "white", 20)
        self.dot.pack(side="left", padx=(0, 8))
        self.n = label(top, "", 14, "bold")
        self.n.pack(side="left")
        self.ipl = label(top, "", 12, color=C["mu"])
        self.ipl.pack(side="left", padx=10)
        self.prio = seg(top, ["Hoch", "Normal", "Niedrig", "Aus"], self.set_prio, 300)
        self.prio.pack(side="right")
        self.tonsw = ctk.CTkSwitch(top, text="Ton", command=self.set_ton, progress_color=C["blue"], width=70, font=font(12, "bold"), text_color=C["ink"])
        self.tonsw.pack(side="right", padx=(0, 18))
        label(top, "Priorität", 12, color=C["mu"]).pack(side="right", padx=8)
        low = ctk.CTkFrame(self, fg_color="transparent")
        low.grid(row=1, column=0, sticky="ew", padx=16, pady=(2, 12))
        std = [("std", "Standard der Stufe"), ("kein", "Kein Ton")]
        pre = lambda ev: (lambda v: self.page.preset_sound(self.cur.get("prio", "normal"), ev) if v == "std" else ("" if v == "kein" else v))
        label(low, "Ton bei ONLINE", 12, color=C["mu"]).pack(side="left", padx=(0, 6))
        self.pon = SoundPicker(low, app, "std", lambda v: self.save(ton_online=v), std, 200, pre("online"))
        self.pon.pack(side="left", padx=(0, 18))
        label(low, "Ton bei OFFLINE", 12, color=C["mu"]).pack(side="left", padx=(0, 6))
        self.pof = SoundPicker(low, app, "std", lambda v: self.save(ton_offline=v), std, 200, pre("offline"))
        self.pof.pack(side="left", padx=(0, 18))
        label(low, "Meldung", 12, color=C["mu"]).pack(side="left", padx=(0, 6))
        self.mel = optmenu(low, ["Standard", "Ja", "Nein"], lambda v: self.save(meldung={"Standard": "std", "Ja": "ja", "Nein": "nein"}[v]), 120)
        self.mel.pack(side="left")

    def save(self, **kw):
        self.cur.update(kw)
        self.app.post("/api/device", {"ip": self.ip, **kw}, ok="Gespeichert")

    def set_prio(self, v):
        self.save(prio=v.lower())

    def set_ton(self):
        """Ton an/aus: aus = nur Meldung bei ONLINE/OFFLINE, ohne Ton."""
        if self.tonsw.get():
            self.save(ton="an", ton_online="std", ton_offline="std")
        else:
            self.save(ton="aus", ton_online="kein", ton_offline="kein", meldung="ja")

    def update(self, d):
        self.dot.set(d["status"])
        if self.cur.get("_n") != (dev_name(d), d["ip"]):
            self.cur["_n"] = (dev_name(d), d["ip"])
            self.n.configure(text=dev_name(d))
            self.ipl.configure(text=d["ip"])
        for k in ("prio", "ton_online", "ton_offline", "meldung"):
            if self.cur.get("srv_" + k) != d.get(k):
                self.cur["srv_" + k] = d.get(k)
                self.cur[k] = d.get(k)
                if k == "prio":
                    self.prio.set(PRIO_TXT.get(d["prio"], "Normal"))
                elif k == "ton_online":
                    self.pon.set(d["ton_online"])
                elif k == "ton_offline":
                    self.pof.set(d["ton_offline"])
                else:
                    self.mel.set({"std": "Standard", "ja": "Ja", "nein": "Nein"}[d["meldung"]])
        stumm = d.get("ton_online") == "kein" and d.get("ton_offline") == "kein"
        (self.tonsw.deselect if stumm else self.tonsw.select)()


class SoundPage(Page):
    title, subtitle = "Töne & Priorität", "Töne getrennt einstellen – Priorität und Töne für jedes Gerät einzeln"
    REP = {"nie": 0, "alle 15 Sekunden": 15, "alle 30 Sekunden": 30, "jede Minute": 60, "alle 5 Minuten": 300}
    DESC = {"hoch": "Wichtige Geräte (Router, Server, Kamera). Der Alarmton wiederholt sich, bis du ihn bestätigst.",
            "normal": "Standard für die meisten Geräte: ein Ton und eine Meldung beim Wechsel.",
            "niedrig": "Unwichtige Geräte: nur ein leiser Hinweis, wenn sie ausfallen, keine Meldung.",
            "aus": "Keine Töne und keine Meldungen – das Gerät steht nur im Protokoll."}

    def build(self):
        self.pick = {}
        self.tabs = seg(self.body, ["Töne", "Priorität & Geräte"], self.switch, 340)
        self.tabs.pack(anchor="w", padx=4, pady=(0, 8))
        self.t1 = ctk.CTkFrame(self.body, fg_color="transparent")
        self.t2 = ctk.CTkFrame(self.body, fg_color="transparent")
        # ---- Toene
        c = card(self.t1)
        c.pack(fill="x", pady=6, padx=4)
        top = ctk.CTkFrame(c, fg_color="transparent")
        top.pack(fill="x", padx=20, pady=(16, 4))
        label(top, "Töne", 16, "bold").pack(side="left")
        self.master_sw = ctk.CTkSwitch(top, text="Alle Töne an", command=self.set_master, progress_color=C["blue"], font=font(13, "bold"), text_color=C["ink"])
        self.master_sw.pack(side="right")
        label(c, "Ton bei „online“ und „offline“ stellst du je Priorität und je Gerät unter „Priorität & Geräte“ ein. Hier sind die Programm-Töne:", 12, color=C["mu"],
              anchor="w", wraplength=800, justify="left").pack(fill="x", padx=20)
        g = ctk.CTkFrame(c, fg_color="transparent")
        g.pack(fill="x", padx=20, pady=(8, 16))
        for r, (k, t, h) in enumerate((("start", "Programmstart", "Klang beim Öffnen des Programms"), ("neu", "Neues Gerät entdeckt", "wenn ein unbekanntes Gerät im Netz auftaucht"),
                                       ("scan", "Scan fertig", "wenn ein Netz-Scan abgeschlossen ist"))):
            label(g, t, 14, "bold", anchor="w").grid(row=r, column=0, sticky="w", pady=7)
            label(g, h, 12, color=C["mu"], anchor="w").grid(row=r, column=1, sticky="w", padx=16)
            p = SoundPicker(g, self.app, "", lambda v, k=k: self.app.save_settings({"sound": {k: v}}), [("", "Kein Ton")], 230)
            p.grid(row=r, column=2, sticky="e", padx=(10, 0))
            g.grid_columnconfigure(1, weight=1)
            self.pick[("sound", k)] = p
        self.cust = self.mk_section(self.t1, "Eigene Töne")
        row = ctk.CTkFrame(self.cust.inner, fg_color="transparent")
        row.pack(fill="x")
        button(row, "WAV-Datei hinzufügen …", self.add_custom, "primary", width=200).pack(side="left")
        label(row, "Eigene Dateien erscheinen danach in allen Ton-Auswahlfeldern.", 12, color=C["mu"]).pack(side="left", padx=12)
        self.custbox = ctk.CTkFrame(self.cust.inner, fg_color="transparent", height=1)
        self.custbox.pack(fill="x", pady=(8, 0))
        lib = self.mk_section(self.t1, "Klangbibliothek zum Probehören")
        self.libbox = lib.inner
        self.build_lib()
        # ---- Prioritaet
        c = card(self.t2)
        c.pack(fill="x", pady=6, padx=4)
        label(c, "Prioritätsstufen", 16, "bold", anchor="w").pack(fill="x", padx=20, pady=(16, 0))
        label(c, "Jede Stufe legt fest, welche Töne gelten. Einzelne Geräte kannst du darunter abweichend einstellen.", 12, color=C["mu"], anchor="w").pack(fill="x", padx=20, pady=(0, 8))
        gr = ctk.CTkFrame(c, fg_color="transparent")
        gr.pack(fill="x", padx=14, pady=(0, 16))
        for i, k in enumerate(("hoch", "normal", "niedrig", "aus")):
            gr.grid_columnconfigure(i, weight=1, uniform="p")
            f = ctk.CTkFrame(gr, fg_color="#F7FAFF", corner_radius=14, border_width=1, border_color=C["line"])
            f.grid(row=0, column=i, sticky="nsew", padx=6)
            fg, bg = PRIO_COL[k]
            badge(f, "  " + PRIO_TXT[k] + "  ", fg, bg, 12).pack(anchor="w", padx=14, pady=(14, 6))
            label(f, self.DESC[k], 11, color=C["mu"], anchor="w", wraplength=170, justify="left").pack(fill="x", padx=14)
            if k != "aus":
                label(f, "Ton bei ONLINE", 11, "bold", C["mu"], anchor="w").pack(fill="x", padx=14, pady=(10, 0))
                po = SoundPicker(f, self.app, "", lambda v, k=k: self.app.save_settings({"prio": {k: {"online": v}}}), [("", "Kein Ton")], 110)
                po.pack(anchor="w", padx=14, pady=2)
                label(f, "Ton bei OFFLINE", 11, "bold", C["mu"], anchor="w").pack(fill="x", padx=14, pady=(6, 0))
                pf = SoundPicker(f, self.app, "", lambda v, k=k: self.app.save_settings({"prio": {k: {"offline": v}}}), [("", "Kein Ton")], 110)
                pf.pack(anchor="w", padx=14, pady=2)
                sw = ctk.CTkSwitch(f, text="Meldung anzeigen", progress_color=C["blue"], font=font(12), text_color=C["ink"],
                                   command=lambda k=k: self.app.save_settings({"prio": {k: {"meldung": bool(self.pick[("meldung", k)].get())}}}))
                sw.pack(anchor="w", padx=14, pady=(10, 4))
                label(f, "Ton wiederholen", 11, "bold", C["mu"], anchor="w").pack(fill="x", padx=14, pady=(4, 0))
                rep = optmenu(f, list(self.REP), lambda v, k=k: self.app.save_settings({"prio": {k: {"wiederholen": self.REP[v]}}}), 160)
                rep.pack(anchor="w", padx=14, pady=(2, 16))
                self.pick[("online", k)], self.pick[("offline", k)], self.pick[("meldung", k)], self.pick[("rep", k)] = po, pf, sw, rep
            else:
                ctk.CTkFrame(f, fg_color="transparent", height=150).pack()
        c = self.mk_section(self.t2, "Alle bekannten Geräte auf einmal",
                            "Mit „Nur Meldung“ kommt bei ONLINE und OFFLINE nur eine Benachrichtigung, ohne Ton. Pro Gerät kannst du das unten mit dem Schalter „Ton“ ändern.")
        rr = ctk.CTkFrame(c.inner, fg_color="transparent")
        rr.pack(fill="x")
        button(rr, "Alle: nur Meldung, kein Ton", lambda: self.bulk("aus"), "primary", width=230).pack(side="left")
        button(rr, "Alle: Ton wieder an", lambda: self.bulk("an"), "soft", width=190).pack(side="left", padx=10)
        c = self.mk_section(self.t2, "Geräte einzeln einstellen", "Jedes Gerät hat eine Priorität. Ton online, Ton offline und Meldung kannst du bei Bedarf einzeln abweichend wählen.")
        self.devlist = RowList(c.inner, lambda p, d: DevPrioRow(p, d, self.app, self), "Noch keine Geräte überwacht.")
        self.switch("Töne")

    def bulk(self, ton):
        n = len((self.app.D.get("state") or {}).get("devices", []))
        self.app.post("/api/device", {"alle": True, "ton": ton},
                      ok=("Alle Geräte: nur Meldung, kein Ton" if ton == "aus" else "Alle Geräte: Ton wieder an") if n else "Noch keine Geräte")

    def mk_section(self, parent, title, hint=None):
        c = card(parent)
        c.pack(fill="x", pady=6, padx=4)
        label(c, title, 16, "bold", anchor="w").pack(fill="x", padx=20, pady=(16, 4))
        if hint:
            label(c, hint, 12, color=C["mu"], anchor="w", wraplength=800, justify="left").pack(fill="x", padx=20)
        c.inner = ctk.CTkFrame(c, fg_color="transparent")
        c.inner.pack(fill="x", padx=20, pady=(6, 16))
        return c

    def switch(self, v):
        self.t1.pack_forget()
        self.t2.pack_forget()
        (self.t1 if v == "Töne" else self.t2).pack(fill="x")

    def preset_sound(self, prio, ev):
        s = self.app.D.get("settings") or {}
        return ((s.get("prio") or {}).get(prio) or {}).get(ev, "")

    def build_lib(self):
        for w in self.libbox.winfo_children():
            w.destroy()
        lib = sounds.library(self.app.gui["custom_sounds"])
        for i, (sid, lab) in enumerate(lib):
            self.libbox.grid_columnconfigure(i % 3, weight=1, uniform="l")
            f = ctk.CTkFrame(self.libbox, fg_color="#F7FAFF", corner_radius=12, height=44)
            f.grid(row=i // 3, column=i % 3, sticky="ew", padx=4, pady=4)
            label(f, lab, 12, "bold", anchor="w").pack(side="left", padx=12, pady=8)
            button(f, "▶", lambda s=sid: sounds.play(s), "soft", width=34, height=28).pack(side="right", padx=8)
        self.lib_n = len(lib)

    def add_custom(self):
        fn = filedialog.askopenfilename(title="WAV-Datei wählen", filetypes=[("WAV-Ton", "*.wav")])
        if fn and fn not in self.app.gui["custom_sounds"]:
            self.app.gui["custom_sounds"].append(fn)
            save_gui(self.app.gui)
            self.app.toast("Ton hinzugefügt")
            self.rebuild()

    def rebuild(self):
        """Nach neuen eigenen Toenen alle Auswahlfelder neu aufbauen."""
        self.app.pages.pop("sound", None)
        self.app.show("sound", force=True)

    def refresh(self):
        s = self.app.D.get("settings")
        st = self.app.D.get("state")
        if not s:
            return
        if s["sound"]["master"] and not self.master_sw.get():
            self.master_sw.select()
        elif not s["sound"]["master"] and self.master_sw.get():
            self.master_sw.deselect()
        for k in ("start", "neu", "scan"):
            self.pick[("sound", k)].set(s["sound"][k])
        for k in ("hoch", "normal", "niedrig"):
            p = s["prio"][k]
            self.pick[("online", k)].set(p["online"])
            self.pick[("offline", k)].set(p["offline"])
            (self.pick[("meldung", k)].select if p["meldung"] else self.pick[("meldung", k)].deselect)()
            rl = next((n for n, v in self.REP.items() if v == p["wiederholen"]), "nie")
            self.pick[("rep", k)].set(rl)
        for w in self.custbox.winfo_children():
            w.destroy()
        for p in self.app.gui["custom_sounds"]:
            r = ctk.CTkFrame(self.custbox, fg_color="#F7FAFF", corner_radius=10)
            r.pack(fill="x", pady=2)
            label(r, os.path.basename(p), 12, anchor="w").pack(side="left", padx=12, pady=6)
            button(r, "Entfernen", lambda p=p: self.rm_custom(p), "danger", width=80, height=26).pack(side="right", padx=8)
        if st:
            self.devlist.sync(st["devices"], lambda d: d["ip"])

    def rm_custom(self, p):
        self.app.gui["custom_sounds"].remove(p)
        save_gui(self.app.gui)
        self.rebuild()

    def set_master(self):
        self.app.save_settings({"sound": {"master": bool(self.master_sw.get())}})


# ---------------------------------------------------------------- Seite: Einstellungen
class SettingsPage(Page):
    title, subtitle = "Einstellungen", "Verbindung, Prüfung, Push-Meldungen und Programm"

    def build(self):
        g = self.app.gui
        # --- Verbindung
        c = self.section("Wo läuft die Überwachung?",
                         "„Dieser PC“: läuft nur, solange das Programm geöffnet oder im Tray ist. „NAS“: die Überwachung läuft dauerhaft auf dem NAS "
                         "(IP Monitor Server), dieses Fenster zeigt sie nur an – auch von unterwegs.")
        r = c.inner
        self.mode = seg(r, ["Dieser PC", "NAS"], self.mode_changed, 220)
        self.mode.set("NAS" if g["mode"] == "nas" else "Dieser PC")
        self.mode.pack(anchor="w", pady=(0, 8))
        self.nasbox = ctk.CTkFrame(r, fg_color="transparent")
        label(self.nasbox, "Adresse des NAS (z. B. http://192.168.178.50:8766 oder https://meinnas.duckdns.org:8766)", 12, color=C["mu"], anchor="w").pack(fill="x")
        self.url = entry(self.nasbox, "http://…", 460)
        self.url.pack(anchor="w", pady=(2, 8))
        self.url.insert(0, g["nas_url"])
        label(self.nasbox, "Zugangscode (den hast du bei der ersten Einrichtung des NAS-Servers festgelegt)", 12, color=C["mu"], anchor="w").pack(fill="x")
        self.code = entry(self.nasbox, "Zugangscode", 300, show="•")
        self.code.pack(anchor="w", pady=(2, 8))
        self.code.insert(0, g["nas_token"])
        self.insec = ctk.CTkCheckBox(self.nasbox, text="Selbst signiertes Zertifikat zulassen", font=font(12), text_color=C["ink"], fg_color=C["blue"])
        if g["nas_insecure"]:
            self.insec.select()
        self.insec.pack(anchor="w", pady=4)
        self.test_lbl = label(self.nasbox, "", 12, "bold", anchor="w")
        row = ctk.CTkFrame(self.nasbox, fg_color="transparent")
        row.pack(anchor="w", pady=4)
        button(row, "Verbindung testen", self.test, "soft", width=160).pack(side="left", padx=(0, 8))
        self.test_lbl.pack(anchor="w")
        self.apply_btn = button(r, "Speichern und neu starten", self.apply_mode, "primary", width=210)
        self.apply_btn.pack(anchor="w", pady=(8, 0))
        self.mode_changed(self.mode.get())
        # --- Abgleich PC <-> NAS
        self.syncc = self.section("Abgleich PC ↔ NAS",
                                  "Geräte, Prioritäten, Töne-Einstellungen und Push werden übertragen. Vorhandene Geräte werden ergänzt und aktualisiert, nichts wird gelöscht. "
                                  "Adresse und Zugangscode des NAS oben eintragen. Das NAS braucht dafür IP Monitor ab Version 2.0.17.")
        row = ctk.CTkFrame(self.syncc.inner, fg_color="transparent")
        row.pack(anchor="w")
        button(row, "Dieser PC → NAS", lambda: self.sync("push"), "primary", width=170).pack(side="left", padx=(0, 8))
        button(row, "NAS → dieser PC", lambda: self.sync("pull"), "soft", width=170).pack(side="left")
        self.sync_lbl = label(self.syncc.inner, "", 12, "bold", anchor="w", justify="left", wraplength=700)
        self.sync_lbl.pack(fill="x", pady=(8, 0))
        # --- Pruefung
        c = self.section("Überwachung", "Wie oft geprüft wird und wann ein Gerät als offline gilt.")
        g2 = c.inner
        self.f = {}
        for i, (k, t, w) in enumerate((("interval", "Prüfung alle … Sekunden", 90), ("fails", "Offline nach … Fehlversuchen", 90),
                                       ("discover", "Neue Geräte suchen alle … Sekunden", 90), ("router", "Router-IP (für Datenverkehr)", 170))):
            label(g2, t, 12, color=C["mu"], anchor="w").grid(row=0, column=i, sticky="w", padx=(0, 14))
            e = entry(g2, "", w)
            e.grid(row=1, column=i, sticky="w", padx=(0, 14), pady=(2, 0))
            self.f[k] = e
        button(g2, "Speichern", self.save_mon, "primary", width=110).grid(row=1, column=4, padx=4)
        # --- Push
        c = self.section("Push-Meldung aufs Handy (ntfy)",
                         "Der Server schickt bei Ausfall eine Nachricht an ein ntfy-Thema. Auf dem Handy die kostenlose App „ntfy“ installieren und dasselbe Thema abonnieren. "
                         "Wähle ein schwer zu erratendes Thema, jeder mit dem Namen kann mitlesen.")
        g3 = c.inner
        label(g3, "Thema", 12, color=C["mu"], anchor="w").grid(row=0, column=0, sticky="w")
        label(g3, "Server", 12, color=C["mu"], anchor="w").grid(row=0, column=1, sticky="w", padx=14)
        self.topic = entry(g3, "z. B. ipmonitor-x7k29q", 240)
        self.topic.grid(row=1, column=0, sticky="w", pady=2)
        self.nserver = entry(g3, "https://ntfy.sh", 240)
        self.nserver.grid(row=1, column=1, sticky="w", padx=14, pady=2)
        button(g3, "Speichern", self.save_ntfy, "primary", width=100).grid(row=1, column=2, padx=4)
        button(g3, "Testmeldung", lambda: self.app.post("/api/pushtest", {}, ok="Testmeldung gesendet"), "soft", width=120).grid(row=1, column=3, padx=4)
        # --- Zugangscode (nur NAS)
        self.cc = self.section("Zugangscode ändern", "Gilt für den Server (Browser/Handy und dieses Programm im NAS-Modus). Mindestens 8 Zeichen.")
        self.newcode = entry(self.cc.inner, "Neuer Zugangscode", 300, show="•")
        self.newcode.pack(side="left")
        button(self.cc.inner, "Ändern", self.change_code, "primary", width=100).pack(side="left", padx=10)
        # --- Programm
        c = self.section("Programm")
        p = c.inner
        self.auto = ctk.CTkSwitch(p, text="Mit Windows starten (im Tray, ohne Fenster)", command=self.set_auto, progress_color=C["blue"], font=font(13), text_color=C["ink"])
        if os.name == "nt":
            self.auto.pack(anchor="w", pady=4)
            if self.app.autostart_on():
                self.auto.select()
        gr = ctk.CTkFrame(p, fg_color="transparent")
        gr.pack(anchor="w", pady=(6, 2))
        label(gr, "Darstellung:", 13, anchor="w").pack(side="left", padx=(0, 10))
        stufen = {"Sehr kompakt": 0.75, "Kompakt": 0.85, "Normal": 1.0, "Groß": 1.15}
        aktuell = min(stufen, key=lambda k: abs(stufen[k] - float(self.app.gui.get("scale", 0.85))))

        def gr_set(name):
            self.app.gui["scale"] = stufen[name]
            save_gui(self.app.gui)
            ctk.set_widget_scaling(stufen[name])
            self.app.toast("Darstellung: " + name)
        seg = ctk.CTkSegmentedButton(gr, values=list(stufen), command=gr_set, font=font(12))
        seg.set(aktuell)
        seg.pack(side="left")
        av = ctk.CTkFrame(p, fg_color="transparent")
        av.pack(anchor="w", pady=(6, 2))
        label(av, "Ansicht:", 13, anchor="w").pack(side="left", padx=(0, 10))

        def av_set(name):
            self.app.gui["ansicht"] = "neu" if name.startswith("Neu") else "klassisch"
            save_gui(self.app.gui)
            self.app.toast("Ansicht: " + name + " (gilt ab dem nächsten Öffnen)")
        segv = ctk.CTkSegmentedButton(av, values=["Neu (Bento, Farben wählbar)", "Klassisch"], command=av_set, font=font(12))
        segv.set("Neu (Bento, Farben wählbar)" if self.app.gui.get("ansicht", "neu") == "neu" else "Klassisch")
        segv.pack(side="left")
        row = ctk.CTkFrame(p, fg_color="transparent")
        row.pack(anchor="w", pady=6)
        button(row, "Alles als JSON exportieren", self.export, "soft", width=210).pack(side="left", padx=(0, 8))
        button(row, "Datenordner öffnen", self.open_data, "soft", width=170).pack(side="left")
        self.about = label(p, "", 12, color=C["mu"], anchor="w", justify="left")
        self.about.pack(fill="x", pady=(8, 0))
        self.loaded = False

    def sync(self, way):
        """Geraete und Einstellungen zwischen lokaler Ueberwachung und NAS abgleichen."""
        if self.app.gui["mode"] == "nas":
            self.sync_lbl.configure(text="Das Programm nutzt schon das NAS – PC und Handy sehen dieselben Daten. Zum Abgleich erst auf „Dieser PC“ umstellen.", text_color=C["mu"])
            return
        c = self.cfg()
        if not c["nas_url"].startswith(("http://", "https://")):
            self.sync_lbl.configure(text="Bitte oben die NAS-Adresse und den Zugangscode eintragen.", text_color=C["bad"])
            return
        self.sync_lbl.configure(text="übertrage …", text_color=C["mu"])
        local = self.app.api

        def run():
            nas = Api(c["nas_url"], c["nas_token"], c["nas_insecure"])
            src, dst = (local, nas) if way == "push" else (nas, local)
            return dst.req("/api/config", src.req("/api/config"))

        def done(r):
            if isinstance(r, ApiAuth):
                self.sync_lbl.configure(text="✗ Zugangscode des NAS falsch", text_color=C["bad"])
            elif isinstance(r, Exception):
                self.sync_lbl.configure(text=f"✗ Fehlgeschlagen: {r}. (Hat das NAS schon Version 2.0.17 oder neuer?)", text_color=C["bad"])
            else:
                ziel = "NAS" if way == "push" else "diesem PC"
                self.sync_lbl.configure(text=f"✓ Fertig: {r.get('gesamt', '?')} Geräte auf {ziel}, davon {r.get('neu', 0)} neu.", text_color=C["ok"])
                self.app.D.pop("settings", None)
                self.app.poke.set()
        self.app.bg(run, done)

    def mode_changed(self, v):
        if v == "NAS":
            self.nasbox.pack(fill="x", before=self.apply_btn)
        else:
            self.nasbox.pack_forget()

    def cfg(self):
        return {"mode": "nas" if self.mode.get() == "NAS" else "lokal", "nas_url": self.url.get().strip().rstrip("/"),
                "nas_token": self.code.get(), "nas_insecure": bool(self.insec.get())}

    def test(self):
        c = self.cfg()
        self.test_lbl.configure(text="teste …", text_color=C["mu"])

        def run():
            a = Api(c["nas_url"], c["nas_token"], c["nas_insecure"])
            v = a.req("/api/version", timeout=6)
            a.req("/api/state", timeout=6)
            return v

        def done(r):
            if isinstance(r, ApiAuth):
                self.test_lbl.configure(text="✗ Server erreicht, aber der Zugangscode ist falsch", text_color=C["bad"])
            elif isinstance(r, Exception):
                self.test_lbl.configure(text=f"✗ Keine Verbindung: {r}", text_color=C["bad"])
            else:
                self.test_lbl.configure(text=f"✓ Verbunden mit IP Monitor Server {r.get('v', '')}", text_color=C["ok"])
        self.app.bg(run, done)

    def apply_mode(self):
        c = self.cfg()
        if c["mode"] == "nas" and not c["nas_url"].startswith(("http://", "https://")):
            self.app.toast("Bitte die NAS-Adresse mit http:// oder https:// eintragen", True)
            return
        self.app.gui.update(c)
        save_gui(self.app.gui)
        self.app.restart()

    def save_mon(self):
        b = {}
        try:
            for k in ("interval", "fails", "discover"):
                if self.f[k].get().strip():
                    b[k] = int(self.f[k].get())
        except ValueError:
            self.app.toast("Bitte ganze Zahlen eintragen", True)
            return
        b["router"] = self.f["router"].get().strip()
        self.app.post("/api/settings", b, ok="Gespeichert", after=lambda: self.app.D.pop("settings", None))

    def save_ntfy(self):
        self.app.post("/api/settings", {"ntfy": {"topic": self.topic.get().strip(), "server": self.nserver.get().strip() or "https://ntfy.sh"}}, ok="Gespeichert")

    def change_code(self):
        v = self.newcode.get()
        if len(v) < 8:
            self.app.toast("Mindestens 8 Zeichen", True)
            return
        if self.app.gui["mode"] == "nas":
            self.app.gui["nas_token"] = v
            save_gui(self.app.gui)
            self.app.api.token = v
        self.app.post("/api/settings", {"zugangscode": v}, ok="Zugangscode geändert", after=lambda: self.newcode.delete(0, "end"))

    def set_auto(self):
        self.app.set_autostart(bool(self.auto.get()))

    def export(self):
        fn = filedialog.asksaveasfilename(defaultextension=".json", initialfile="ip-monitor-export.json", filetypes=[("JSON", "*.json")])
        if fn:
            self.app.bg(lambda: self.app.api.req("/api/export.json", raw=True),
                        lambda b: self.app.toast("Speichern fehlgeschlagen", True) if isinstance(b, Exception) else (open(fn, "wb").write(b), self.app.toast("Export gespeichert")))

    def open_data(self):
        try:
            if os.name == "nt":
                os.startfile(DATA_DIR)
            else:
                subprocess.Popen(["xdg-open", DATA_DIR])
        except Exception:
            self.app.toast(DATA_DIR)

    def refresh(self):
        s = self.app.D.get("settings")
        nas = self.app.gui["mode"] == "nas"
        if nas:
            self.cc.pack(fill="x", pady=7, padx=4, before=self.cc.master.winfo_children()[-1]) if not self.cc.winfo_ismapped() else None
        else:
            self.cc.pack_forget()
        where = f"NAS {self.app.gui['nas_url']}" if nas else DATA_DIR
        self.about.configure(text=f"IP Monitor {VERSION}   ·   Überwachung läuft auf: {'dem ' + where if nas else 'diesem PC'}\nDaten: {where if not nas else 'liegen auf dem NAS'}")
        if s and not self.loaded:
            self.loaded = True
            for k in ("interval", "fails", "discover", "router"):
                self.f[k].delete(0, "end")
                self.f[k].insert(0, str(s[k]))
            self.topic.delete(0, "end")
            self.topic.insert(0, s["ntfy"]["topic"])
            self.nserver.delete(0, "end")
            self.nserver.insert(0, s["ntfy"]["server"])
        if "settings" not in self.app.D:
            self.loaded = False


# ---------------------------------------------------------------- Geraete-Infos
class InfoWin(ctk.CTkToplevel):
    def __init__(self, app, ip):
        super().__init__(app)
        self.app, self.ip = app, ip
        self.title(f"Geräte-Infos {ip}")
        self.geometry("620x680")
        self.configure(fg_color=C["bg"])
        self.after(200, lambda: self.lift())
        label(self, ip, 22, "bold", anchor="w").pack(fill="x", padx=22, pady=(18, 0))
        self.sub = label(self, "wird ausgelesen … (kann einige Sekunden dauern)", 12, color=C["mu"], anchor="w")
        self.sub.pack(fill="x", padx=22)
        self.prog = ctk.CTkProgressBar(self, mode="indeterminate", height=6, progress_color=C["blue"], fg_color=C["sky"])
        self.prog.pack(fill="x", padx=22, pady=8)
        self.prog.start()
        self.box = ctk.CTkScrollableFrame(self, fg_color="transparent", scrollbar_button_color=C["sky2"])
        self.box.pack(fill="both", expand=True, padx=10, pady=(0, 10))
        app.bg(lambda: app.api.req("/api/scan?ip=" + ip, timeout=90), self.got)

    def row(self, parent, k, v):
        r = ctk.CTkFrame(parent, fg_color="transparent")
        r.pack(fill="x", padx=14, pady=3)
        label(r, k, 12, "bold", C["mu"], anchor="w", width=150).pack(side="left", anchor="n")
        label(r, str(v), 12, anchor="w", justify="left", wraplength=380).pack(side="left", fill="x", expand=True)

    def got(self, r):
        if not self.winfo_exists():
            return
        self.prog.stop()
        self.prog.destroy()
        if isinstance(r, Exception):
            self.sub.configure(text=f"Fehler: {r}", text_color=C["bad"])
            return
        self.sub.configure(text=r.get("auto_name") or r.get("hostname") or "")
        c = card(self.box)
        c.pack(fill="x", pady=6, padx=4)
        label(c, "Allgemein", 15, "bold", anchor="w").pack(fill="x", padx=14, pady=(12, 4))
        mac = r.get("mac") or ""
        tt = r.get("typ_tipp")
        srv = r.get("server")
        rows = [("Status", "erreichbar" if r.get("erreichbar") else "keine Antwort"), ("Erkannter Name", r.get("auto_name")), ("Hostname", r.get("hostname")),
                ("MAC / Hersteller", (mac + "  " + (r.get("hersteller") or "")).strip()),
                ("Betriebssystem-Tipp", (r.get("os_tipp") or "") + (f" (TTL {r['ttl']})" if r.get("ttl") and "TTL" not in (r.get("os_tipp") or "") else "")),
                ("Geräte-Tipp", ", ".join(tt) if isinstance(tt, list) else tt), ("Webserver", ", ".join(map(str, srv)) if isinstance(srv, list) else srv),
                ("mDNS", r.get("mdns")), ("NetBIOS", r.get("netbios")), ("SNMP", r.get("snmp")), ("UPnP", r.get("upnp")), ("Hinweis", r.get("hinweis"))]
        for k, v in rows:
            if v:
                self.row(c, k, v if not isinstance(v, (dict, list)) else json.dumps(v, ensure_ascii=False))
        label(c, "", 4).pack()
        ports = r.get("ports") or []
        if ports:
            c = card(self.box)
            c.pack(fill="x", pady=6, padx=4)
            label(c, f"Offene Ports ({len(ports)})", 15, "bold", anchor="w").pack(fill="x", padx=14, pady=(12, 4))
            for p in ports:
                t = f"{p.get('port')}  {p.get('dienst', '')}"
                extra = p.get("titel") or ""
                z = p.get("zertifikat") or {}
                if isinstance(z, dict) and z.get("subject"):
                    extra += ("  ·  " if extra else "") + "Zertifikat: " + str(z["subject"])
                self.row(c, t, extra or "–")
            label(c, "", 4).pack()
        if not any(v for _, v in rows) and not ports:
            label(self.box, "Dieses Gerät gibt keine Infos preis.", 13, color=C["mu"]).pack(pady=20)


# ---------------------------------------------------------------- Mini-Fenster an der Uhr
class MiniWin(ctk.CTkToplevel):
    W, H = 330, 420

    def __init__(self, app):
        super().__init__(app)
        self.app = app
        self.overrideredirect(True)
        self.attributes("-topmost", True)
        self.configure(fg_color=C["blue"])
        x, y = self.work_corner()
        self.geometry(f"{self.W}x{self.H}+{x - self.W - 12}+{y - self.H - 12}")
        inner = ctk.CTkFrame(self, fg_color=C["bg"], corner_radius=0)
        inner.pack(fill="both", expand=True, padx=2, pady=2)
        top = ctk.CTkFrame(inner, fg_color=C["blue"], corner_radius=0, height=52)
        top.pack(fill="x")
        top.pack_propagate(False)
        label(top, "IP Monitor", 15, "bold", "white").pack(side="left", padx=14)
        self.sum = label(top, "", 12, color="#DCE8FF")
        self.sum.pack(side="left")
        x_ = ctk.CTkButton(top, text="✕", width=30, height=28, fg_color="transparent", hover_color=C["blue2"], text_color="white", command=self.destroy)
        x_.pack(side="right", padx=8)
        self.box = ctk.CTkScrollableFrame(inner, fg_color="transparent", scrollbar_button_color=C["sky2"])
        self.box.pack(fill="both", expand=True, padx=6, pady=6)
        self.neu = label(inner, "", 12, "bold", C["blue2"])
        self.neu.pack(pady=(0, 4))
        button(inner, "Programm öffnen", app.show_main, "primary", height=34).pack(fill="x", padx=12, pady=(0, 12))
        self.bind("<Escape>", lambda e: self.destroy())
        self.rows = {}
        self.focus_force()
        self.refresh()
        self.tick()

    def work_corner(self):
        if os.name == "nt":
            try:
                import ctypes
                from ctypes import wintypes
                r = wintypes.RECT()
                ctypes.windll.user32.SystemParametersInfoW(0x0030, 0, ctypes.byref(r), 0)
                return r.right, r.bottom
            except Exception:
                pass
        return self.winfo_screenwidth(), self.winfo_screenheight() - 40

    def tick(self):
        if not self.winfo_exists():
            return
        self.refresh()
        self.after(1500, self.tick)

    def refresh(self):
        st = self.app.D.get("state")
        if not st:
            return
        devs = st["devices"]
        up = sum(1 for d in devs if d["status"] == "EIN")
        self.sum.configure(text=f"  {up} von {len(devs)} online")
        for ip in list(self.rows):
            if ip not in {d["ip"] for d in devs}:
                self.rows.pop(ip).destroy()
        online = [d for d in devs if d["status"] == "EIN"]
        keep = {d["ip"] for d in online}
        for ip in list(self.rows):
            if ip not in keep:
                self.rows.pop(ip).destroy()
        for d in sorted(online, key=lambda d: ip_key(d["ip"])):
            if d["ip"] not in self.rows:
                f = ctk.CTkFrame(self.box, fg_color="white", corner_radius=10)
                f.dot = PulseDot(f, "white", 18)
                f.dot.pack(side="left", padx=(8, 4), pady=6)
                col = ctk.CTkFrame(f, fg_color="transparent")
                col.pack(side="left", fill="x", expand=True, pady=4)
                f.n = label(col, "", 13, "bold", anchor="w")
                f.n.pack(fill="x")
                f.i = label(col, "", 11, color=C["mu"], anchor="w")
                f.i.pack(fill="x")
                f.s = label(f, "EIN", 11, "bold", C["ok"])
                f.s.pack(side="right", padx=8)
                self.rows[d["ip"]] = f
                f.pack(fill="x", pady=2)
            f = self.rows[d["ip"]]
            f.dot.set(d["status"])
            f.n.configure(text=dev_name(d))
            f.i.configure(text=d["ip"])
        if not online:
            if not hasattr(self, "none"):
                self.none = label(self.box, "Keiner aus der Liste ist gerade online.", 12, color=C["mu"], anchor="w")
            self.none.pack(fill="x", padx=10, pady=14)
        elif hasattr(self, "none"):
            self.none.pack_forget()
        n = sum(1 for x in self.app.D.get("neu", []) if x["neu"])
        self.neu.configure(text=f"✚ {n} neue{'s' if n == 1 else ''} Gerät{'e' if n != 1 else ''}" if n else "")


# ---------------------------------------------------------------- Tray-Symbol
def tray_image(color, dot=None):
    from PIL import Image, ImageDraw
    im = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.ellipse((4, 4, 60, 60), fill=color)
    d.ellipse((17, 17, 47, 47), outline="white", width=5)
    d.ellipse((27, 27, 37, 37), fill="white")
    if dot:
        d.ellipse((38, 0, 64, 26), fill=dot, outline="white", width=3)
    return im


# ---------------------------------------------------------------- Seite: PC aufwecken
def pc_wlan_check(aktivieren=False):
    """Netzwerkadapter dieses PCs prüfen (mit Admin-Rückfrage), optional Magic Packet einschalten."""
    fd, out = tempfile.mkstemp(suffix=".json")
    os.close(fd)
    ziel = out.replace("'", "''")
    enable = ("Get-NetAdapter -Physical | ForEach-Object { Enable-NetAdapterPowerManagement -Name $_.Name -WakeOnMagicPacket "
              "-ErrorAction SilentlyContinue }\n") if aktivieren else ""
    script = enable + ("$r = @(Get-NetAdapter -Physical | ForEach-Object { $p = Get-NetAdapterPowerManagement -Name $_.Name "
                       "-ErrorAction SilentlyContinue; [pscustomobject]@{ name = $_.Name; geraet = $_.InterfaceDescription; "
                       "mac = $_.MacAddress; magic = [string]$p.WakeOnMagicPacket } })\n"
                       f"ConvertTo-Json -InputObject $r | Set-Content -LiteralPath '{ziel}' -Encoding UTF8\n")
    enc = base64.b64encode(script.encode("utf-16-le")).decode()
    cmd = ("Start-Process powershell -Verb RunAs -Wait -WindowStyle Hidden -ArgumentList "
           f"'-NoProfile','-EncodedCommand','{enc}'")
    try:
        subprocess.run(["powershell", "-NoProfile", "-Command", cmd], timeout=120,
                       creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        with open(out, encoding="utf-8-sig") as f:
            text = f.read().strip()
    finally:
        os.remove(out)
    if not text:
        raise RuntimeError("Prüfung abgebrochen (Administrator-Rückfrage mit Ja bestätigen)")
    r = json.loads(text)
    return r if isinstance(r, list) else [r]


class WakePage(Page):
    title, subtitle = "PC aufwecken", "Computer im Heimnetz aus dem Standby wecken"

    def build(self):
        s = self.section("Meine PCs")
        self.liste = ctk.CTkFrame(s.inner, fg_color="transparent")
        self.liste.pack(fill="x")
        add = self.section("PC hinzufügen", "MAC-Adresse des Adapters eintragen. Die IP-Adresse ist für die Anzeige EIN/AUS.")
        row = ctk.CTkFrame(add.inner, fg_color="transparent")
        row.pack(fill="x")
        self.fname, self.fmac, self.fip = entry(row, "Name", 160), entry(row, "MAC-Adresse", 200), entry(row, "IP-Adresse", 150)
        for e in (self.fname, self.fmac, self.fip):
            e.pack(side="left", padx=(0, 8))
        button(row, "Speichern", self.add, "primary", width=110).pack(side="left")
        chk = self.section("Kann dieser PC geweckt werden?", "Prüft die Netzwerkadapter dieses Windows-PCs. Windows fragt nach Administratorrechten.")
        row2 = ctk.CTkFrame(chk.inner, fg_color="transparent")
        row2.pack(fill="x")
        button(row2, "Prüfen", lambda: self.check(False), "primary", width=110).pack(side="left", padx=(0, 8))
        button(row2, "Aufwecken einschalten", lambda: self.check(True), "soft", width=200).pack(side="left")
        self.result = ctk.CTkFrame(chk.inner, fg_color="transparent", height=1)
        self.result.pack(fill="x", pady=(10, 0))
        anm = self.section("Anmeldung nach dem Aufwachen", "Gilt für diesen PC. Ohne Anmeldung kommt jeder, der davor sitzt, direkt an deine Daten. "
                           "Nach dem Ändern einmal neu starten.")
        self.anm_info = label(anm.inner, "Wird geprüft …", 13, "bold", C["mu"], anchor="w", justify="left")
        self.anm_info.pack(fill="x", pady=(0, 8))
        row3 = ctk.CTkFrame(anm.inner, fg_color="transparent")
        row3.pack(fill="x")
        button(row3, "Prüfen", lambda: self.anmeldung_tun(anmeldung.pruefen), "primary", width=110).pack(side="left", padx=(0, 8))
        button(row3, "Ohne Anmeldung", lambda: self.anmeldung_tun(lambda: anmeldung.setzen(False)), "soft", width=160).pack(side="left", padx=(0, 8))
        button(row3, "Mit Anmeldung", lambda: self.anmeldung_tun(lambda: anmeldung.setzen(True)), "ghost", width=160).pack(side="left")
        if os.name == "nt":
            self.anmeldung_tun(anmeldung.pruefen)
        else:
            self.anm_info.configure(text="Nur unter Windows möglich")
        self.sig, self.loading, self.last = None, False, 0.0
        self.load()

    def refresh(self):
        if time.time() - self.last > 8:
            self.load()

    def load(self):
        if self.loading:
            return
        self.loading, self.last = True, time.time()
        self.app.bg(lambda: self.app.api.req("/api/wol", timeout=15), self.fill)

    def fill(self, r):
        self.loading = False
        fehler = isinstance(r, Exception)
        pcs = [] if fehler else r.get("pcs", [])
        sig = (fehler, str(pcs))
        if sig == self.sig:
            return
        self.sig = sig
        for w in self.liste.winfo_children():
            w.destroy()
        if not pcs:
            label(self.liste, "Server nicht erreichbar oder noch nicht aktualisiert." if fehler else "Noch kein PC eingetragen.",
                  12, color=C["mu"], anchor="w").pack(fill="x")
        for p in pcs:
            row = ctk.CTkFrame(self.liste, fg_color="transparent")
            row.pack(fill="x", pady=3)
            st = f"   ·   {p['status']}" if p.get("status") else ""
            label(row, f"{p['name']}{st}\n{p['mac']}  {p.get('ip', '')}", 13, anchor="w", justify="left").pack(side="left")
            button(row, "Löschen", lambda p=p: self.remove(p), "danger", width=90, height=32).pack(side="right")
            button(row, "Aufwecken", lambda p=p: self.act({"aktion": "wake", "mac": p["mac"]}, "Aufweckpaket gesendet"),
                   "primary", width=110, height=32).pack(side="right", padx=8)

    def act(self, body, ok, after=None):
        def done():
            self.sig, self.last = None, 0.0
            self.load()
            if after:
                after()
        self.app.post("/api/wol", body, ok=ok, after=done)

    def add(self):
        def clear():
            for e in (self.fname, self.fmac, self.fip):
                e.delete(0, "end")
        self.act({"aktion": "add", "name": self.fname.get(), "mac": self.fmac.get(), "ip": self.fip.get()}, "PC gespeichert", clear)

    def remove(self, p):
        if messagebox.askyesno("Löschen", f"{p['name']} aus der Liste entfernen?"):
            self.act({"aktion": "del", "mac": p["mac"]}, "PC entfernt")

    def anmeldung_tun(self, fn):
        if os.name != "nt":
            self.app.toast("Nur unter Windows möglich", True)
            return
        self.app.bg(fn, self.anmeldung_zeigen)

    def anmeldung_zeigen(self, r):
        if isinstance(r, Exception):
            self.app.toast(str(r), True)
            return
        a = {True: "Anmeldung nach dem Standby: AKTIVIERT", False: "Anmeldung nach dem Standby: AUS",
             None: "Anmeldung nach dem Standby: nicht feststellbar"}[r["anmeldung"]]
        b = "Sperrbild: an" if r["sperrbild"] else "Sperrbild: aus"
        self.anm_info.configure(text=f"{a}\n{b}", text_color=C["ink"])

    def check(self, aktivieren):
        if os.name != "nt":
            self.app.toast("Nur unter Windows möglich", True)
            return
        self.app.toast("Prüfung läuft …")
        self.app.bg(lambda: pc_wlan_check(aktivieren), self.show_check)

    def show_check(self, r):
        if isinstance(r, Exception):
            self.app.toast(str(r), True)
            return
        for w in self.result.winfo_children():
            w.destroy()
        texte = {"Enabled": ("Aufwecken ist eingeschaltet", C["ok"]), "Disabled": ("Möglich, aber ausgeschaltet", "#8A5A00"),
                 "Unsupported": ("Nicht unterstützt", C["bad"])}
        for a in r:
            text, farbe = texte.get(a.get("magic"), ("Unklar", C["mu"]))
            row = ctk.CTkFrame(self.result, fg_color="transparent")
            row.pack(fill="x", pady=3)
            label(row, f"{a.get('name')}  ({a.get('geraet')})\n{a.get('mac')}", 12, anchor="w", justify="left").pack(side="left")
            label(row, text, 13, "bold", farbe, anchor="e").pack(side="right")
            button(row, "Übernehmen", lambda a=a: self.take(a), "ghost", width=110, height=30).pack(side="right", padx=10)

    def take(self, a):
        for e, v in ((self.fname, socket.gethostname()), (self.fmac, a.get("mac", "")), (self.fip, core.my_ip() or "")):
            e.delete(0, "end")
            e.insert(0, v)
        self.app.toast("Oben eingetragen, IP prüfen und speichern")


# ---------------------------------------------------------------- Seite: Herunterfahren (schwarzes Bild)
class OffPage(Page):
    title, subtitle = "Herunterfahren", "Schwarzes Bild statt echtem Herunterfahren – der PC läuft weiter"

    def build(self):
        s = self.section("Windows-Knopf", "Blendet Herunterfahren, Neu starten und Energie sparen im Startmenü aus. "
                         "Gilt nach dem Ab- und wieder Anmelden. Die Taste am Gehäuse bleibt aktiv.")
        self.sw = ctk.CTkSwitch(s.inner, text="Windows-Herunterfahren deaktivieren", font=font(13, "bold"), command=self.toggle)
        self.sw.pack(anchor="w")
        if schwarzbild.knopf_ausgeblendet():
            self.sw.select()
        b = self.section("Schwarzes Bild", f"Maus und Tastatur sind {schwarzbild.MINUTEN} Minuten gesperrt, danach kommt Windows zurück. "
                         "Notausgang: Strg+Alt+Entf, dann Esc.")
        row = ctk.CTkFrame(b.inner, fg_color="transparent")
        row.pack(fill="x")
        button(row, "Jetzt „herunterfahren“", lambda: self.run(schwarzbild.starten), "primary", width=200).pack(side="left", padx=(0, 8))
        button(row, "Knopf auf den Desktop", lambda: self.run(schwarzbild.desktop_verknuepfung, "Verknüpfung erstellt"), "soft", width=200).pack(side="left")
        v = self.section("Protokoll")
        self.info = label(v.inner, "", 12, anchor="w", justify="left")
        self.info.pack(fill="x")
        self.refresh()

    def refresh(self):
        self.info.configure(text="\n".join(schwarzbild.verlauf(DATA_DIR)) or "Noch kein Eintrag.")

    def run(self, fn, ok=None):
        if os.name != "nt":
            self.app.toast("Nur unter Windows möglich", True)
            return

        def done(r):
            if isinstance(r, Exception):
                self.app.toast(str(r), True)
            elif ok:
                self.app.toast(ok)
        self.app.bg(fn, done)

    def toggle(self):
        an = bool(self.sw.get())

        def done(r):
            if isinstance(r, Exception):
                self.app.toast(str(r), True)
                self.sw.deselect() if an else self.sw.select()
            else:
                self.app.toast("Gespeichert – bitte einmal ab- und wieder anmelden")
        if os.name != "nt":
            done(RuntimeError("Nur unter Windows möglich"))
            return
        self.app.bg(lambda: schwarzbild.knopf_setzen(an), done)


NAV = [("home", "⌂", "Geräte", HomePage), ("dash", "▦", "Übersicht", DashboardPage), ("devices", "▤", "Geräte", DevicesPage), ("neu", "✚", "Neue Geräte", NeuPage), ("funk", "✺", "Funk-Umgebung", FunkPage), ("wohn", "⌂", "Wohnung", WohnungPage),
       ("hist", "◷", "Verlauf", HistoryPage), ("log", "≡", "Protokoll", LogPage), ("sound", "♪", "Töne & Priorität", SoundPage),
       ("set", "⚙", "Einstellungen", SettingsPage), ("wake", "⏻", "PC aufwecken", WakePage), ("off", "■", "Herunterfahren", OffPage)]


class App(ctk.CTk):
    def __init__(self, start_hidden=False, start_mini=False):
        ctk.set_appearance_mode("light")
        ctk.set_default_color_theme("blue")
        try:
            ctk.set_widget_scaling(max(0.6, min(1.4, float(load_gui().get("scale", 0.85)))))      # Darstellung: kompakt (0,85) standardmaessig
        except Exception:
            pass
        super().__init__(fg_color=C["bg"])
        K.init_anim(self)
        self.title("IP Monitor")
        self.geometry("1000x660+60+30")
        self.minsize(780, 520)
        try:
            ico = res_path("icon.ico")
            if os.name == "nt" and os.path.exists(ico):
                self.iconbitmap(ico)
        except Exception:
            pass
        self.gui = load_gui()
        self.D, self.alarms, self.acked = {}, {}, set()
        self.prev, self.prev_neu, self.first = {}, None, True
        self.q = queue.Queue()
        self.pages, self.cur, self.mini, self.tray, self.quitting = {}, None, None, None, False
        self.conn_ok, self.poke = None, threading.Event()
        self.web, self.web_fail, self.web_t0 = None, False, 0
        self.ctrl_srv = None
        sounds.init(DATA_DIR)
        self.funk_last = None
        self.start_engine()
        self.build_ui()
        self.toast_w = Toast(self)
        self.protocol("WM_DELETE_WINDOW", self.on_close)
        self.start_tray()
        self.start_control()
        threading.Thread(target=self.poller, daemon=True).start()
        threading.Thread(target=self.funk_scanner, daemon=True).start()
        self.after(100, self.pump)
        self.after(1000, self.alarm_tick)
        self.show("home")
        if self.gui["mode"] == "nas" and not self.gui["nas_url"]:
            self.show("set")
        if start_hidden and self.tray:
            self.withdraw()                                          # beim Hochfahren nur das Mini-Fenster
            start_mini = True
        elif self.gui.get("ansicht", "neu") == "neu" and os.name == "nt" and not (self.gui["mode"] == "nas" and not self.gui["nas_url"]):
            self.withdraw()                                          # neue Ansicht: eigenes WebView2-Fenster statt dieses Fensters
            self.after(300, lambda: self.open_web() or (self.deiconify(), self.splash()))
        else:
            self.splash()
        if os.name == "nt":                                          # startet Windows uns neu, dann ebenfalls im Hintergrund
            try:
                import ctypes
                ctypes.windll.kernel32.RegisterApplicationRestart("--tray", 0)
            except Exception:
                pass
        if start_mini:
            self.after(900, self.open_mini)

    # ---- Kern lokal starten oder mit NAS verbinden
    def start_engine(self):
        if self.gui["mode"] == "nas":
            self.api = Api(self.gui["nas_url"] or "http://127.0.0.1:1", self.gui["nas_token"], self.gui["nas_insecure"])
            self.local = False
            return
        self.local = True
        try:
            tok = open(LOCALTOKEN, encoding="utf-8").read().strip()
        except Exception:
            tok = ""
        if len(tok) < 16:
            tok = secrets.token_hex(16)
            try:
                with open(LOCALTOKEN, "w", encoding="utf-8") as f:
                    f.write(tok)
                os.chmod(LOCALTOKEN, 0o600)
            except Exception:
                pass
        last = None
        for port in range(8766, 8780):
            try:
                core.start_background("127.0.0.1", port, tok)
                self.api = Api(f"http://127.0.0.1:{port}", tok)
                return
            except OSError as e:
                last = e
        raise SystemExit(f"Kein freier Port für die Überwachung: {last}")

    # ---- Aufbau
    def build_ui(self):
        self.grid_columnconfigure(0, weight=1)
        self.grid_rowconfigure(1, weight=1)
        outer = ctk.CTkFrame(self, fg_color="white", corner_radius=0)
        outer.grid(row=0, column=0, sticky="ew")
        bar = ctk.CTkFrame(outer, fg_color="white", corner_radius=0, height=60)
        bar.pack(fill="x")
        ctk.CTkFrame(outer, fg_color=C["blue"], corner_radius=0, height=3).pack(fill="x")     # blauer Strich unter der Leiste (Design B)
        bar.grid_propagate(False)
        bar.grid_columnconfigure(3, weight=1)
        logo = tk.Canvas(bar, width=44, height=44, bg="white", highlightthickness=0)
        logo.grid(row=0, column=0, padx=(18, 8), pady=8)
        self.logo = logo
        logo.create_oval(5, 5, 39, 39, outline=C["blue"], width=3)
        logo.create_oval(14, 14, 30, 30, outline=C["blue"], width=3)
        logo.create_oval(20, 20, 24, 24, fill=C["blue"], outline=C["blue"])
        self.back = ctk.CTkButton(bar, text="‹  Geräte", width=96, height=34, corner_radius=17, fg_color=C["sky"], hover_color=C["sky2"],
                                  text_color=C["blue2"], font=font(13, "bold"), command=lambda: self.show("home"))
        self.ttl = label(bar, "IP Monitor", 20, "bold", C["blue2"], anchor="w")
        self.ttl.grid(row=0, column=2, padx=(2, 12), sticky="w")
        self.conn = ctk.CTkLabel(bar, text="", font=font(12), text_color=C["mu"], anchor="e", justify="right")
        self.conn.grid(row=0, column=3, padx=12, sticky="e")
        self.cnt_up = ctk.CTkLabel(bar, text="", width=78, height=30, corner_radius=15, font=font(13, "bold"), fg_color=C["okbg"], text_color=C["ok"])
        self.cnt_dn = ctk.CTkLabel(bar, text="", width=78, height=30, corner_radius=15, font=font(13, "bold"), fg_color=C["badbg"], text_color=C["bad"])
        self.cnt_up.grid(row=0, column=4, padx=4)
        self.cnt_dn.grid(row=0, column=5, padx=4)
        self.menub = ctk.CTkButton(bar, text="☰  Menü", width=104, height=36, corner_radius=18, fg_color=C["sky"], hover_color=C["sky2"],
                                   text_color=C["blue2"], font=font(14, "bold"), command=self.toggle_drawer)
        self.menub.grid(row=0, column=6, padx=(8, 18))
        self.main = ctk.CTkFrame(self, fg_color="transparent")
        self.main.grid(row=1, column=0, sticky="nsew", padx=(22, 14), pady=(14, 12))
        self.main.grid_columnconfigure(0, weight=1)
        self.main.grid_rowconfigure(0, weight=1)
        self.build_drawer()

    # ---- Menue von rechts mit aufklappbaren Gruppen
    GROUPS = [("Geräte", [("dash", "Übersicht"), ("devices", "Geräte verwalten"), ("neu", "Neue Geräte")]),
              ("Netzwerk", [("wake", "PC aufwecken"), ("off", "Herunterfahren"), ("funk", "Funk-Umgebung"), ("wohn", "Wohnung (Grundriss)"), ("hist", "Verlauf"), ("log", "Protokoll")]),
              ("Einstellungen", [("sound", "Töne & Priorität"), ("set", "Einstellungen")])]

    def build_drawer(self):
        self.drawer_open, self.drawer_x = False, 0.0
        self.bind_all("<Button-1>", self._outside_click, add="+")
        self.drawer = ctk.CTkFrame(self, fg_color="white", corner_radius=0, width=320, border_width=0)
        self.drawer.pack_propagate(False)
        head = ctk.CTkFrame(self.drawer, fg_color=C["blue"], corner_radius=0, height=64)
        head.pack(fill="x")
        label(head, "Menü", 20, "bold", "white", anchor="w").pack(side="left", padx=20, pady=16)
        ctk.CTkButton(head, text="✕", width=38, height=38, corner_radius=19, fg_color="#4D80FF", hover_color="#6B94FF", text_color="white",
                      font=font(15, "bold"), command=self.close_drawer).pack(side="right", padx=14)
        body = ctk.CTkScrollableFrame(self.drawer, fg_color="transparent", scrollbar_button_color=C["sky2"])
        body.pack(fill="both", expand=True, padx=8, pady=8)
        self.navb, self.groups = {}, {}
        self.navb["home"] = ctk.CTkButton(body, text="⌂   Geräte (Start)", anchor="w", height=46, corner_radius=14, fg_color="transparent",
                                          hover_color=C["sky"], text_color=C["ink"], font=font(14, "bold"), command=lambda: self.show("home"))
        self.navb["home"].pack(fill="x", padx=6, pady=(2, 6))
        for gname, items in self.GROUPS:
            hb = ctk.CTkButton(body, text=f"▸   {gname}", anchor="w", height=44, corner_radius=14, fg_color=C["sky"], hover_color=C["sky2"],
                               text_color=C["blue2"], font=font(14, "bold"))
            hb.pack(fill="x", padx=6, pady=(4, 0))
            box = ctk.CTkFrame(body, fg_color="transparent")
            self.groups[gname] = [hb, box, False]
            hb.configure(command=lambda g=gname: self.toggle_group(g))
            for key, txt in items:
                b = ctk.CTkButton(box, text=txt, anchor="w", height=40, corner_radius=12, fg_color="transparent", hover_color=C["sky"],
                                  text_color=C["ink"], font=font(13, "bold"), command=lambda k=key: self.show(k))
                b.pack(fill="x", padx=(22, 6), pady=1)
                self.navb[key] = b
        ctk.CTkFrame(body, height=1, fg_color=C["line"]).pack(fill="x", padx=10, pady=12)
        button(body, "Netz scannen", lambda: (self.close_drawer(), self.go_scan()), "primary", height=40).pack(fill="x", padx=8, pady=3)
        button(body, "Mini-Fenster", lambda: (self.close_drawer(), self.open_mini()), "soft", height=40).pack(fill="x", padx=8, pady=3)
        label(self.drawer, f"Version {VERSION}", 11, color=C["mu"], anchor="w").pack(fill="x", padx=22, pady=(0, 12))
        self.toggle_group("Geräte")

    def toggle_group(self, g, force=None):
        hb, box, openg = self.groups[g]
        openg = (not openg) if force is None else force
        self.groups[g][2] = openg
        hb.configure(text=("▾   " if openg else "▸   ") + g)
        if openg:
            box.pack(fill="x", after=hb)
        else:
            box.pack_forget()

    def toggle_drawer(self):
        self.close_drawer() if self.drawer_open else self.open_drawer()

    def open_drawer(self):
        self.drawer_open = True
        self.drawer.place(relx=1.0, y=0, relheight=1, anchor="ne", x=int(320 * (1 - self.drawer_x)))
        self.drawer.lift()
        self._slide(1.0)

    def close_drawer(self):
        if self.drawer_open:
            self.drawer_open = False
            self._slide(0.0)

    def _outside_click(self, e):
        if not self.drawer_open:
            return
        w = e.widget
        while w is not None:
            if w is self.drawer or w is self.menub:
                return
            w = getattr(w, "master", None)
        self.close_drawer()

    def _slide(self, to):
        a = self.drawer_x

        def mv(p):
            try:
                self.drawer_x = a + (to - a) * p
                self.drawer.place_configure(x=int(320 * (1 - self.drawer_x)))
                if p >= 1 and to == 0.0 and not self.drawer_open:
                    self.drawer.place_forget()
            except tk.TclError:
                pass
        K.ANIM.tween(0.22, mv)

    def splash(self):
        sp = tk.Canvas(self, bg=C["blue"], highlightthickness=0)
        sp.place(x=0, y=0, relwidth=1, relheight=1)
        t0 = time.time()
        sounds.play((self.D.get("settings") or {}).get("sound", {}).get("start", "g_start") if self.D.get("settings") else "g_start")

        def frame(now):
            t = now - t0
            if not sp.winfo_exists():
                return False
            sp.delete("all")
            w, h = sp.winfo_width(), sp.winfo_height()
            cx, cy = w / 2, h / 2 - 20
            for i in range(4):
                r = 30 + i * 26 + 6 * math.sin(t * 3 + i)
                a = (t * (1.4 - i * 0.25)) * 57
                sp.create_arc(cx - r, cy - r, cx + r, cy + r, start=a, extent=200 - i * 30, style="arc", outline=mix(C["blue"], "#FFFFFF", 0.9 - i * 0.18), width=3)
            sp.create_oval(cx - 8, cy - 8, cx + 8, cy + 8, fill="white", outline="")
            sp.create_text(cx, cy + 150, text="IP Monitor", fill="white", font=(K.FONT, 26, "bold"))
            sp.create_text(cx, cy + 184, text="Netzwerk wird überwacht …", fill="#CFE0FF", font=(K.FONT, 12))
            if t > 1.6:
                sp.destroy()
                return False
        K.ANIM.add(frame)

    def show(self, name, force=False):
        if force and name in self.pages:
            self.pages.pop(name).destroy()
            self.cur = None
        if name == self.cur:
            return
        if name not in self.pages:
            cls = next(c for k, _, _, c in NAV if k == name)
            self.pages[name] = cls(self.main, self)
        old = self.pages.get(self.cur)
        if old:
            old.grid_forget()
        self.cur = name
        pg = self.pages[name]
        if name == "funk":
            self.navb["funk"].configure(text="Funk-Umgebung")
        pg.grid(row=0, column=0, sticky="nsew")
        pg.refresh()
        titles = {k: t for k, _, t, _ in NAV}
        titles.update({"devices": "Geräte verwalten", "dash": "Übersicht", "wohn": "Wohnung"})
        if name == "home":
            self.back.grid_forget()
            self.cnt_up.grid(row=0, column=4, padx=4)
            self.cnt_dn.grid(row=0, column=5, padx=4)
            self.ttl.configure(text="IP Monitor")
        else:
            self.back.grid(row=0, column=1, padx=(2, 8))
            self.cnt_up.grid_forget()
            self.cnt_dn.grid_forget()
            self.ttl.configure(text=titles.get(name, name))
        for k, b in self.navb.items():
            on = k == name
            b.configure(fg_color=C["sky2"] if on else ("transparent" if k != "home" else "transparent"), text_color=C["blue2"] if on else C["ink"])
        self.close_drawer()
        pg.grid_configure(padx=(28, 0))

        def mv(p):
            try:
                pg.grid_configure(padx=(int(28 * (1 - p)), 0))
            except tk.TclError:
                pass
        K.ANIM.tween(0.28, mv)

    def funk_act(self, aktion, key=None, wert=None):
        self.post("/api/funk/act", {"aktion": aktion, "key": key, "wert": wert})

    def funk_scan_once(self):
        """Funk-Umgebung dieses PCs abfragen und an den Server melden."""
        cfg = (self.D.get("funk") or {}).get("cfg", {})
        found, arten, status = funk.lokal_scannen(cfg.get("wlan", True), cfg.get("ble", True))
        self.api.req("/api/funk/scan", {"quelle": socket.gethostname()[:30] or "PC", "liste": found, "arten": arten, "status": status})

    def funk_scanner(self):
        while not self.quitting:
            cfg = (self.D.get("funk") or {}).get("cfg")
            wait = 5
            if cfg and cfg.get("auto") and self.gui.get("funk_scan", True) and self.conn_ok:
                try:
                    self.funk_scan_once()
                except Exception:
                    pass
                wait = max(10, int(cfg.get("intervall", 30)))
            for _ in range(wait):
                if self.quitting:
                    return
                time.sleep(1)

    def toast(self, text, bad=False):
        self.toast_w.show(text, bad)

    # ---- Hintergrundarbeit
    def bg(self, fn, cb=None):
        def run():
            try:
                r = fn()
            except Exception as e:
                r = e
            if cb:
                self.q.put(("call", cb, r))
        threading.Thread(target=run, daemon=True).start()

    def post(self, path, body, ok=None, after=None):
        def done(r):
            if isinstance(r, Exception):
                self.toast(str(r), True)
                return
            if ok:
                self.toast(ok)
            if after:
                after()
            self.poke.set()
        self.bg(lambda: self.api.req(path, body), done)

    def save_settings(self, patch):
        s = self.D.get("settings")
        if s:                                                            # sofort anzeigen, dann speichern
            for k, v in patch.items():
                if isinstance(v, dict):
                    for kk, vv in v.items():
                        if isinstance(vv, dict):
                            s[k].setdefault(kk, {}).update(vv)
                        else:
                            s[k][kk] = vv
        self.post("/api/settings", patch)

    def poller(self):
        n = 0
        while not self.quitting:
            try:
                st = self.api.req("/api/state", timeout=6)
                self.q.put(("data", "state", st))
                if n % 2 == 0:
                    self.q.put(("data", "neu", self.api.req("/api/neu", timeout=6).get("liste", [])))
                    self.q.put(("data", "traffic", self.api.req("/api/traffic", timeout=6)))
                try:
                    self.q.put(("data", "funk", self.api.req("/api/funk", timeout=6)))
                except ApiAuth:
                    raise
                except Exception:
                    pass
                if n % 6 == 0 or "settings" not in self.D:
                    self.q.put(("data", "settings", self.api.req("/api/settings", timeout=6)))
                self.q.put(("conn", True, ""))
            except ApiAuth:
                self.q.put(("conn", False, "Zugangscode falsch"))
            except Exception as e:
                self.q.put(("conn", False, str(e)))
            n += 1
            self.poke.wait(2.0)
            self.poke.clear()

    def pump(self):
        changed = set()
        try:
            while True:
                it = self.q.get_nowait()
                if it[0] == "call":
                    try:
                        it[1](it[2])
                    except Exception as e:
                        print("Fehler:", e, file=sys.stderr)
                elif it[0] == "data":
                    self.D[it[1]] = it[2]
                    changed.add(it[1])
                    if it[1] == "funk":
                        self.on_funk(it[2])
                elif it[0] == "conn":
                    if it[1] != self.conn_ok:
                        self.conn_ok = it[1]
                        where = "Dieser PC" if self.local else "NAS"
                        self.conn.configure(text=f"●  {where}: verbunden" if it[1] else f"●  {where}: keine Verbindung\n{it[2][:60]}")
                elif it[0] == "cmd":
                    self.command(it[1])
        except queue.Empty:
            pass
        if "state" in changed:
            self.on_state()
        if "neu" in changed:
            self.on_neu()
        if changed:
            pg = self.pages.get(self.cur)
            if pg:
                try:
                    pg.refresh()
                except Exception as e:
                    print("Seitenfehler:", e, file=sys.stderr)
            self.update_tray()
            n = sum(1 for x in self.D.get("neu", []) if x["neu"])
            self.navb["neu"].configure(text="Neue Geräte" + (f"   ● {n}" if n else ""))
        self.after(120, self.pump)

    # ---- Ereignisse: Toene, Meldungen, Alarm
    def sound_on(self):
        s = (self.D.get("settings") or {}).get("sound", {})
        return s.get("master", True)

    def play(self, sid):
        if sid and self.sound_on():
            sounds.play(sid)

    def on_funk(self, F):
        ev = F.get("events", [])
        last = max([e["id"] for e in ev], default=0)
        if self.funk_last is None:
            self.funk_last = last
            return
        for e in ev:
            if e["id"] > self.funk_last:
                self.toast(f"Funk: {e['name']} – {e['text']}", e["art"] == "WEG")
                if F["cfg"].get("ton"):
                    self.play(F["cfg"]["ton"])
                if self.cur != "funk":
                    self.navb["funk"].configure(text="Funk-Umgebung   ●")
        self.funk_last = max(self.funk_last, last)

    def on_state(self):
        devs = self.D["state"]["devices"]
        cur = {d["ip"]: d["status"] for d in devs}
        if not self.first:
            for d in devs:
                old, new, al = self.prev.get(d["ip"]), d["status"], d["alert"]
                if old and new and old != new:
                    if new == "AUS":
                        self.play(al["offline"])
                        if al["meldung"]:
                            self.notify("Gerät offline", f"{dev_name(d)} ({d['ip']}) antwortet nicht mehr")
                        if al["prio"] == "hoch" and al.get("wiederholen"):
                            self.alarms[d["ip"]] = time.time() + al["wiederholen"]
                    elif new == "EIN":
                        self.play(al["online"])
                        if al["meldung"]:
                            self.notify("Gerät wieder online", f"{dev_name(d)} ({d['ip']})")
                        self.alarms.pop(d["ip"], None)
                        self.acked.discard(d["ip"])
        else:
            for d in devs:                                               # schon beim Start offene Alarme
                if d["status"] == "AUS" and d["alert"]["prio"] == "hoch" and d["alert"].get("wiederholen"):
                    self.alarms[d["ip"]] = time.time() + d["alert"]["wiederholen"]
        self.first = False
        self.prev = cur
        for ip in list(self.alarms):
            if ip not in cur:
                self.alarms.pop(ip)

    def on_neu(self):
        keys = {x["key"] for x in self.D["neu"] if x["neu"]}
        if self.prev_neu is not None:
            new = [x for x in self.D["neu"] if x["neu"] and x["key"] not in self.prev_neu]
            if new:
                s = (self.D.get("settings") or {}).get("sound", {})
                self.play(s.get("neu", "g_neu"))
                x = new[0]
                self.notify("Neues Gerät im Netz", f"{x['name'] or x['ip']} ({x['ip']})" + (f" und {len(new) - 1} weitere" if len(new) > 1 else ""))
        self.prev_neu = keys

    def alarm_tick(self):
        now = time.time()
        for ip, t in list(self.alarms.items()):
            if ip in self.acked:
                continue
            d = next((x for x in (self.D.get("state") or {}).get("devices", []) if x["ip"] == ip), None)
            if d and now >= t:
                self.play(d["alert"]["offline"] or "g_alarm")
                self.alarms[ip] = now + max(10, d["alert"].get("wiederholen") or 30)
        self.after(1000, self.alarm_tick)

    def ack_alarms(self):
        self.acked |= set(self.alarms)
        self.alarms.clear()
        for k in ("home", "dash"):
            pg = self.pages.get(k)
            if pg:
                pg.refresh()

    def notify(self, title, text):
        try:
            if self.state() == "withdrawn":          # grosses Fenster geschlossen -> keine Benachrichtigungen
                return
        except Exception:
            pass
        if self.tray:
            try:
                self.tray.notify(text, title)
            except Exception:
                pass

    # ---- Fenster
    def open_web(self):
        """Neue Ansicht (Bento-Design, WebView2) in eigenem Prozess; False = klassisches Fenster nehmen."""
        if self.gui.get("ansicht", "neu") != "neu" or self.web_fail or os.name != "nt":
            return False
        if self.gui["mode"] == "nas" and not self.gui["nas_url"]:
            return False
        if self.web is not None and self.web.poll() is None:
            fenster_nach_vorn()
            return True
        env = dict(os.environ, IPM_WEB_URL=self.api.base, IPM_WEB_TOKEN=self.api.token)
        args = [sys.executable] + ([] if FROZEN else [os.path.abspath(sys.argv[0])]) + ["--web"]
        try:
            log = open(os.path.join(DATA_DIR, "ansicht.log"), "w", encoding="utf-8")
            self.web = subprocess.Popen(args, env=env, stdout=log, stderr=log, creationflags=0x08000000)
        except Exception:
            self.web_fail = True
            return False
        self.web_t0 = time.time()
        self.after(3500, self.web_check)
        return True

    def web_check(self):
        p = self.web
        if p is not None and p.poll() not in (None, 0) and time.time() - self.web_t0 < 30:
            code = p.returncode
            self.web_fail, self.web = True, None
            self.toast({3: "Der Server ist noch alt und kennt die neue Ansicht nicht. Einstellungen → „Server aktualisieren“, danach Programm neu starten. Bis dahin: klassische Ansicht.",
                        4: "Server nicht erreichbar. Klassische Ansicht wird genommen."}.get(code, "Neue Ansicht startet nicht (Edge WebView2 fehlt?). Klassische Ansicht wird genommen."), True)
            self.deiconify()
            self.lift()

    def show_main(self):
        if self.open_web():
            return
        self.deiconify()
        self.state("normal")
        self.lift()
        self.focus_force()

    def show_info(self, ip):
        InfoWin(self, ip)

    def go_scan(self):
        self.show("devices")
        pg = self.pages["devices"]
        self.after(100, pg.start_scan)

    def open_mini(self):
        if self.mini is not None and self.mini.winfo_exists():
            self.mini.destroy()
        self.mini = MiniWin(self)

    def on_close(self):
        if self.tray:
            self.withdraw()
            if not self.D.get("_hint"):
                self.D["_hint"] = True
                self.notify("IP Monitor läuft weiter", "Das Symbol bei der Uhr öffnet das Mini-Fenster. Beenden über Rechtsklick.")
        else:
            self.quit_app()

    def quit_app(self):
        if self.quitting:
            return
        self.quitting = True
        try:
            if self.web is not None and self.web.poll() is None:
                self.web.terminate()
        except Exception:
            pass
        try:
            if self.tray:
                self.tray.stop()
        except Exception:
            pass
        try:
            core.save_hist()
            core.STOP.set()
        except Exception:
            pass
        try:
            self.destroy()
        except Exception:
            pass
        os._exit(0)

    def restart(self):
        args = [sys.executable] + ([] if FROZEN else [os.path.abspath(sys.argv[0])]) + [a for a in sys.argv[1:] if a not in ("--tray",)]
        try:
            core.save_hist()
        except Exception:
            pass
        subprocess.Popen(args)
        self.quit_app()

    # ---- Tray
    def start_tray(self):
        try:
            import pystray
        except Exception:
            return
        try:
            menu = pystray.Menu(
                pystray.MenuItem("Mini-Fenster", lambda i, m: self.q.put(("cmd", "mini")), default=True),
                pystray.MenuItem("Programm öffnen", lambda i, m: self.q.put(("cmd", "show"))),
                pystray.MenuItem("Neue Geräte", lambda i, m: self.q.put(("cmd", "neu"))),
                pystray.MenuItem("Beenden", lambda i, m: self.q.put(("cmd", "quit"))))
            self.tray = pystray.Icon("ipmonitor", tray_image("#2F6BFF"), "IP Monitor", menu)
            if hasattr(self.tray, "run_detached"):
                try:
                    self.tray.run_detached()
                    return
                except Exception:
                    pass
            threading.Thread(target=self.tray.run, daemon=True).start()
        except Exception:
            self.tray = None

    def update_tray(self):
        if not self.tray or not self.D.get("state"):
            return
        devs = self.D["state"]["devices"]
        up = sum(1 for d in devs if d["status"] == "EIN")
        down = sum(1 for d in devs if d["status"] == "AUS")
        n = sum(1 for x in self.D.get("neu", []) if x["neu"])
        key = (down > 0, n > 0, bool(devs))
        if key != getattr(self, "_tk", None):
            self._tk = key
            try:
                self.tray.icon = tray_image("#E5384A" if down else "#12A150" if devs else "#2F6BFF", "#2F6BFF" if n else None)
            except Exception:
                pass
        try:
            self.tray.title = f"IP Monitor – {up} von {len(devs)} online" + (f", {n} neu" if n else "")
        except Exception:
            pass

    def command(self, c):
        if c == "show":
            self.show_main()
        elif c == "mini":
            self.open_mini()
        elif c == "neu":
            self.show_main()
            self.show("neu")
        elif c == "quit":
            self.quit_app()

    # ---- nur eine Instanz
    def start_control(self):
        try:
            s = socket.socket()
            if hasattr(socket, "SO_EXCLUSIVEADDRUSE"):        # Windows: Anschluss nur einmal vergeben (SO_REUSEADDR liesse einen zweiten zu)
                s.setsockopt(socket.SOL_SOCKET, socket.SO_EXCLUSIVEADDRUSE, 1)
            else:
                s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            s.bind(("127.0.0.1", CTRL_PORT))
            s.listen(4)
        except OSError:
            return
        self.ctrl_srv = s

        def loop():
            while True:
                try:
                    c, _ = s.accept()
                    c.settimeout(2)
                    cmd = c.recv(64).decode("utf-8", "ignore").strip()
                    if cmd == "VERSION":
                        c.sendall(VERSION.encode())
                    elif cmd in ("SHOW", "MINI", "QUIT"):
                        self.q.put(("cmd", cmd.lower()))
                        c.sendall(b"OK")
                    c.close()
                except Exception:
                    pass
        threading.Thread(target=loop, daemon=True).start()

    # ---- Windows-Autostart
    RUNKEY = r"Software\Microsoft\Windows\CurrentVersion\Run"

    def autostart_on(self):
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.RUNKEY) as k:
                winreg.QueryValueEx(k, "IPMonitor")
            return True
        except Exception:
            return False

    def set_autostart(self, on):
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.RUNKEY, 0, winreg.KEY_SET_VALUE) as k:
                if on:
                    cmd = f'"{sys.executable}" --tray' if FROZEN else f'"{sys.executable}" "{os.path.abspath(sys.argv[0])}" --tray'
                    winreg.SetValueEx(k, "IPMonitor", 0, winreg.REG_SZ, cmd)
                else:
                    winreg.DeleteValue(k, "IPMonitor")
            self.toast("Autostart eingeschaltet" if on else "Autostart ausgeschaltet")
        except Exception as e:
            self.toast(f"Autostart nicht möglich: {e}", True)


def web_main():
    """Eigener Prozess: zeigt die Seite /desktop des Ueberwachungs-Kerns in einem WebView2-Fenster (Edge-Technik)."""
    import webview
    import urllib.parse
    base = os.environ.get("IPM_WEB_URL", "").rstrip("/")
    tok = os.environ.get("IPM_WEB_TOKEN", "")
    url = base + "/desktop?t=" + urllib.parse.quote(tok)
    try:                                                             # kennt der Server die neue Seite ueberhaupt?
        with urllib.request.urlopen(urllib.request.Request(url), timeout=8) as r:
            seite = r.read()
    except Exception:
        sys.exit(4)                                                  # Server nicht erreichbar
    if b'id="v-home"' not in seite:
        sys.exit(3)                                                  # alter Server ohne neue Seite
    webview.create_window("IP Monitor", url, width=1000, height=640, min_size=(700, 460), background_color="#FBF6EE")
    speicher = os.path.join(DATA_DIR, "webview")
    os.makedirs(speicher, exist_ok=True)
    webview.start(private_mode=False, storage_path=speicher)


def fenster_nach_vorn(titel="IP Monitor"):
    """Holt ein schon offenes, sichtbares Fenster mit diesem Titel nach vorn."""
    if os.name != "nt":
        return False
    try:
        import ctypes
        from ctypes import wintypes
        u = ctypes.windll.user32
        gefunden = []

        @ctypes.WINFUNCTYPE(wintypes.BOOL, wintypes.HWND, wintypes.LPARAM)
        def cb(h, _):
            if u.IsWindowVisible(h):
                n = u.GetWindowTextLengthW(h)
                b = ctypes.create_unicode_buffer(n + 1)
                u.GetWindowTextW(h, b, n + 1)
                if b.value == titel:
                    gefunden.append(h)
            return True
        u.EnumWindows(cb, 0)
        if gefunden:
            u.ShowWindow(gefunden[0], 9)
            u.SetForegroundWindow(gefunden[0])
            return True
    except Exception:
        pass
    return False


def ctrl_send(cmd, timeout=1.5):
    try:
        with socket.create_connection(("127.0.0.1", CTRL_PORT), timeout=timeout) as c:
            c.sendall(cmd.encode())
            c.settimeout(timeout)
            return c.recv(64).decode()
    except Exception:
        return None


_MUTEX = None


def einzige_instanz():
    """Windows-Sperre mit festem Namen: zweiter Start erkennt sofort, dass IP Monitor schon laeuft (unabhaengig vom Netz-Anschluss)."""
    global _MUTEX
    if os.name != "nt":
        return True
    try:
        import ctypes
        _MUTEX = ctypes.windll.kernel32.CreateMutexW(None, False, "IPMonitor_Einzel_Instanz")
        return ctypes.windll.kernel32.GetLastError() != 183       # 183 = gibt es schon
    except Exception:
        return True


def main():
    args = sys.argv[1:]
    if "--schwarz" in args:                                          # eigener Prozess, als Administrator
        schwarzbild.zeigen(DATA_DIR)
        return
    if "--web" in args:                                              # eigener Prozess fuer die neue Ansicht
        web_main()
        return
    tray, mini = "--tray" in args, "--mini" in args
    v = ctrl_send("VERSION")
    if v and not re.fullmatch(r"\d+(\.\d+)*", v.strip()):
        v = None                                                     # antwortet ein anderes Programm auf dem Anschluss
    if v:                                                            # laeuft schon
        if v == VERSION:
            if not tray:                                             # zweiter Autostart darf das grosse Fenster nicht oeffnen
                ctrl_send("MINI" if mini else "SHOW")
            return
        ctrl_send("QUIT")                                            # aeltere Version ablösen
        time.sleep(2.0)
    if not einzige_instanz():
        time.sleep(3.0)                                              # alte Instanz beendet sich gerade?
        if not einzige_instanz():
            ctrl_send("MINI" if mini else "SHOW")
            return
    App(start_hidden=tray, start_mini=mini).mainloop()


if __name__ == "__main__":
    main()
