# -*- coding: utf-8 -*-
"""Bausteine fuer die Oberflaeche von IP Monitor: Farben (Weiss-Blau), Animationen, Diagramme, Radar."""
import math
import time
import tkinter as tk

import customtkinter as ctk

C = dict(bg="#F3F7FD", card="#FFFFFF", line="#DCE6F7", blue="#2F6BFF", blue2="#1E4FD8", sky="#E8F0FF", sky2="#D5E4FF",
         ink="#0F1F3D", mu="#5B6B86", ok="#12A150", okbg="#DDF5E8", bad="#E5384A", badbg="#FDE6E9", warn="#F59E0B",
         warnbg="#FEF1D6", side="#2F6BFF")
FONT = "Segoe UI"


def font(size=13, weight="normal"):
    return ctk.CTkFont(family=FONT, size=size, weight=weight)


def hex2rgb(c):
    c = {"white": "#FFFFFF", "black": "#000000"}.get(c, c).lstrip("#")
    return tuple(int(c[i:i + 2], 16) for i in (0, 2, 4))


def mix(c1, c2, t):
    a, b = hex2rgb(c1), hex2rgb(c2)
    return "#%02x%02x%02x" % tuple(int(a[i] + (b[i] - a[i]) * t) for i in range(3))


def ease_out(p):
    return 1 - (1 - p) ** 3


def ease_io(p):
    return 3 * p * p - 2 * p ** 3


class Animator:
    """Ein einziger Zeitgeber (ca. 30 Bilder/s) fuer alle Animationen."""

    def __init__(self, root):
        self.root, self.items, self.running = root, [], False

    def add(self, fn):
        self.items.append(fn)
        if not self.running:
            self.running = True
            self.root.after(33, self._tick)

    def _tick(self):
        now, keep = time.time(), []
        for fn in self.items:
            try:
                if fn(now) is not False:
                    keep.append(fn)
            except tk.TclError:
                pass                      # Widget wurde geschlossen
            except Exception:
                pass
        self.items = keep
        if keep:
            self.root.after(33, self._tick)
        else:
            self.running = False

    def tween(self, dur, update, done=None, ease=ease_out):
        t0 = time.time()

        def f(now):
            p = min(1.0, (now - t0) / dur)
            update(ease(p))
            if p >= 1.0:
                if done:
                    done()
                return False
        self.add(f)


ANIM = None


def init_anim(root):
    global ANIM, FONT
    try:
        import tkinter.font as tkf
        fam = set(tkf.families(root))
        for f in ("Segoe UI", "Open Sans", "Fira Sans", "DejaVu Sans", "Helvetica"):
            if f in fam:
                FONT = f
                break
    except Exception:
        pass
    ANIM = Animator(root)
    return ANIM


# ---------------------------------------------------------------- einfache Bausteine
def card(master, **kw):
    kw.setdefault("fg_color", C["card"])
    kw.setdefault("corner_radius", 18)
    kw.setdefault("border_width", 1)
    kw.setdefault("border_color", C["line"])
    return ctk.CTkFrame(master, **kw)


def button(master, text, command=None, kind="primary", width=None, height=38, **kw):
    st = {"primary": dict(fg_color=C["blue"], hover_color=C["blue2"], text_color="white"),
          "soft": dict(fg_color=C["sky"], hover_color=C["sky2"], text_color=C["blue2"]),
          "white": dict(fg_color="white", hover_color=C["sky"], text_color=C["blue2"]),
          "ghost": dict(fg_color="transparent", hover_color=C["sky"], text_color=C["blue2"], border_width=1, border_color=C["line"]),
          "danger": dict(fg_color=C["badbg"], hover_color="#FBD0D6", text_color="#B3202F")}[kind]
    st.update(kw)
    if width:
        st["width"] = width
    return ctk.CTkButton(master, text=text, command=command, height=height, corner_radius=12, font=font(13, "bold"), **st)


def badge(master, text, fg, bg, size=11):
    return ctk.CTkLabel(master, text=text, text_color=fg, fg_color=bg, corner_radius=9, height=22, font=font(size, "bold"))


def label(master, text="", size=13, weight="normal", color=None, **kw):
    return ctk.CTkLabel(master, text=text, font=font(size, weight), text_color=color or C["ink"], **kw)


def rounded_poly(cv, x0, y0, x1, y1, r, **kw):
    pts = [x0 + r, y0, x1 - r, y0, x1, y0, x1, y0 + r, x1, y1 - r, x1, y1, x1 - r, y1, x0 + r, y1, x0, y1, x0, y1 - r, x0, y0 + r, x0, y0]
    return cv.create_polygon(pts, smooth=True, **kw)


# ---------------------------------------------------------------- pulsierender Statuspunkt
class PulseDot(tk.Canvas):
    def __init__(self, master, bg, size=22):
        super().__init__(master, width=size, height=size, bg=bg, highlightthickness=0, bd=0)
        self.bgc, self.s, self.status = bg, size, None
        self.t0 = time.time() + (id(self) % 100) / 50.0
        ANIM.add(self._frame)

    def set(self, status):
        self.status = status

    def _frame(self, now):
        self.delete("all")
        c, s = self.s / 2, self.s
        col = {"EIN": C["ok"], "AUS": C["bad"]}.get(self.status, "#B5C4D8")
        if self.status in ("EIN", "AUS"):
            per = 2.2 if self.status == "EIN" else 1.0
            p = ((now - self.t0) % per) / per
            r = 5 + p * (s / 2 - 5)
            self.create_oval(c - r, c - r, c + r, c + r, outline=mix(col, self.bgc, 0.35 + 0.65 * p), width=2)
        self.create_oval(c - 5, c - 5, c + 5, c + 5, fill=col, outline="")


# ---------------------------------------------------------------- Kopfbereich mit Verlauf und Radar
class Hero(tk.Canvas):
    def __init__(self, master, height=200):
        super().__init__(master, height=height, bg=C["bg"], highlightthickness=0, bd=0)
        self.h, self.devs, self.big, self.shown = height, [], "", 0.0
        self.sub, self.target, self.t0 = "", 0, time.time()
        self.bind("<Configure>", lambda e: self._bg())
        ANIM.add(self._frame)

    def _bg(self):
        self.delete("bg")
        w, h, r = self.winfo_width(), self.h, 22
        if w < 50:
            return
        for y in range(h):
            inset = 0
            if y < r:
                inset = r - math.sqrt(max(0, r * r - (r - y) ** 2))
            elif y > h - r:
                inset = r - math.sqrt(max(0, r * r - (y - (h - r)) ** 2))
            col = mix("#2F6BFF", "#6FA3FF", y / h * 0.55)
            self.create_line(inset, y, w - inset, y, fill=col, tags="bg")
        for (cx, cy, rad, t) in ((w * 0.55, h * 0.1, 150, 0.10), (w - 40, h + 20, 190, 0.08), (60, h + 40, 120, 0.07)):
            self.create_oval(cx - rad, cy - rad, cx + rad, cy + rad, fill=mix("#4C86FF", "#FFFFFF", t), outline="", tags="bg")
        self.tag_lower("bg")
        self._clip = True

    def set(self, big, sub, devices, count):
        self.big, self.sub, self.devs, self.target = big, sub, devices, count

    def _frame(self, now):
        w, h = self.winfo_width(), self.h
        if w < 50:
            return
        if not self.find_withtag("bg"):
            self._bg()
        self.delete("fg")
        self.shown += (self.target - self.shown) * 0.18
        shown = int(round(self.shown))
        txt = self.big.replace("{n}", str(shown))
        self.create_text(34, 52, text="Netzwerk-Überblick", anchor="w", fill="#CFE0FF", font=(FONT, 12, "bold"), tags="fg")
        self.create_text(34, 98, text=txt, anchor="w", fill="white", font=(FONT, 34, "bold"), tags="fg")
        self.create_text(34, 142, text=self.sub, anchor="w", fill="#E3EDFF", font=(FONT, 12), tags="fg", width=max(200, w - 380))
        # Radar
        cx, cy, R = w - 130, h / 2, min(78, h / 2 - 14)
        for k in (1.0, 0.66, 0.33):
            self.create_oval(cx - R * k, cy - R * k, cx + R * k, cy + R * k, outline=mix("#6FA3FF", "#FFFFFF", 0.35), width=1, tags="fg")
        self.create_line(cx - R, cy, cx + R, cy, fill=mix("#6FA3FF", "#FFFFFF", 0.25), tags="fg")
        self.create_line(cx, cy - R, cx, cy + R, fill=mix("#6FA3FF", "#FFFFFF", 0.25), tags="fg")
        ang = ((now - self.t0) * 1.7) % (2 * math.pi)
        for i in range(26):
            a = ang - i * 0.045
            col = mix("#FFFFFF", "#4C86FF", min(1, i / 26 * 1.1))
            self.create_line(cx, cy, cx + R * math.cos(a), cy + R * math.sin(a), fill=col, width=3 if i < 6 else 2, tags="fg")
        for i, (name, st) in enumerate(self.devs[:24]):
            hsh = (sum(ord(c) * (k + 3) for k, c in enumerate(name)) * 2654435761) % 10007
            a, rr = (hsh % 360) * math.pi / 180, R * (0.25 + 0.7 * ((hsh // 360) % 10) / 10)
            x, y = cx + rr * math.cos(a), cy + rr * math.sin(a)
            diff = (ang - a) % (2 * math.pi)
            glow = max(0.0, 1 - diff / 1.6)
            base = "#FFFFFF" if st == "EIN" else "#FFC2CA" if st == "AUS" else "#9DBBFF"
            rad = 3.2 + glow * 2.8
            if st == "AUS":
                base = mix("#FF8A98", "#FFFFFF", glow)
            self.create_oval(x - rad, y - rad, x + rad, y + rad, fill=base, outline="", tags="fg")
            if glow > 0.5:
                g = rad + 4 * glow
                self.create_oval(x - g, y - g, x + g, y + g, outline=mix("#6FA3FF", "#FFFFFF", glow), tags="fg")
        self.create_oval(cx - 4, cy - 4, cx + 4, cy + 4, fill="white", outline="", tags="fg")


# ---------------------------------------------------------------- Diagramm (Balken / Linie)
def nice_max(v):
    if v <= 0:
        return 1
    e = 10 ** math.floor(math.log10(v))
    for m in (1, 2, 2.5, 5, 10):
        if v <= m * e:
            return m * e
    return 10 * e


class Chart(tk.Canvas):
    def __init__(self, master, height=190, color=None, kind="bar", fmt=lambda v: f"{v:g}", ymax=None):
        super().__init__(master, height=height, bg="white", highlightthickness=0, bd=0)
        self.color, self.kind, self.fmt, self.fixed_max = color or C["blue"], kind, fmt, ymax
        self.labels, self.values, self.p, self.hover = [], [], 1.0, None
        self.bind("<Configure>", lambda e: self.draw())
        self.bind("<Motion>", self._move)
        self.bind("<Leave>", lambda e: (setattr(self, "hover", None), self.draw()))

    def set(self, labels, values, animate=True):
        same = values == self.values
        self.labels, self.values = labels, values
        if animate and not same:
            self.p = 0.0
            ANIM.tween(0.55, lambda e: (setattr(self, "p", e), self.draw()))
        else:
            self.draw()

    def _geom(self):
        w, h = self.winfo_width(), self.winfo_height()
        return w, h, 74, 12, 12, 26

    def _move(self, e):
        w, h, pl, pr, pt, pb = self._geom()
        n = len(self.values)
        if n:
            i = int((e.x - pl) / max(1, (w - pl - pr) / n))
            self.hover = i if 0 <= i < n else None
            self.draw()

    def draw(self):
        self.delete("all")
        w, h, pl, pr, pt, pb = self._geom()
        if w < 80 or h < 60:
            return
        vals = [v for v in self.values if v is not None]
        top = self.fixed_max or nice_max(max(vals) if vals else 1)
        for i in range(5):
            y = pt + (h - pt - pb) * i / 4
            self.create_line(pl, y, w - pr, y, fill="#E8EEF9")
            self.create_text(pl - 8, y, text=self.fmt(top * (4 - i) / 4), anchor="e", fill=C["mu"], font=(FONT, 8))
        n = len(self.values)
        if not n:
            return
        slot = (w - pl - pr) / n
        base = h - pb
        pts = []
        for i, v in enumerate(self.values):
            x = pl + slot * (i + 0.5)
            if v is None:
                continue
            hh = (base - pt) * min(1.0, v / top) * self.p
            hot = (self.hover == i)
            col = C["blue2"] if hot else self.color
            if self.kind == "bar":
                bw = max(3, slot * 0.64)
                self.create_rectangle(x - bw / 2, base - hh, x + bw / 2, base, fill=col, outline="")
                if bw > 6 and hh > 6:
                    self.create_oval(x - bw / 2, base - hh - bw / 4, x + bw / 2, base - hh + bw / 4, fill=col, outline="")
            else:
                pts.append((x, base - hh))
        if self.kind == "line" and pts:
            poly = [pts[0][0], base] + [c for p in pts for c in p] + [pts[-1][0], base]
            self.create_polygon(poly, fill="#EAF1FF", outline="")
            for i in range(5):
                y = pt + (base - pt) * i / 4
                self.create_line(pl, y, w - pr, y, fill="#E3EBF8")
            if len(pts) > 1:
                self.create_line([c for p in pts for c in p], fill=self.color, width=2.5, smooth=True)
            for (x, y) in pts:
                self.create_oval(x - 2.5, y - 2.5, x + 2.5, y + 2.5, fill="white", outline=self.color, width=2)
        step = max(1, n // 8)
        for i in range(0, n, step):
            self.create_text(pl + slot * (i + 0.5), h - 10, text=self.labels[i], fill=C["mu"], font=(FONT, 8))
        if self.hover is not None and 0 <= self.hover < n:
            i, v = self.hover, self.values[self.hover]
            x = pl + slot * (i + 0.5)
            self.create_line(x, pt, x, base, fill=C["sky2"], dash=(3, 3))
            t = f"{self.labels[i]}: " + ("keine Daten" if v is None else self.fmt(v))
            tx = min(max(x, pl + 70), w - pr - 70)
            self.create_rectangle(tx - 66, pt - 2, tx + 66, pt + 20, fill=C["ink"], outline="")
            self.create_text(tx, pt + 9, text=t, fill="white", font=(FONT, 9, "bold"))


class Spark(tk.Canvas):
    def __init__(self, master, height=46, color=None, bg="white"):
        super().__init__(master, height=height, bg=bg, highlightthickness=0, bd=0)
        self.vals, self.color = [], color or C["blue"]
        self.bind("<Configure>", lambda e: self.set(self.vals))

    def set(self, vals):
        self.vals = list(vals)[-60:]
        self.delete("all")
        w, h = self.winfo_width(), self.winfo_height()
        if len(self.vals) < 2 or w < 20:
            return
        top = max(max(self.vals), 1)
        pts = [(i * (w - 2) / (len(self.vals) - 1) + 1, h - 3 - (h - 8) * v / top) for i, v in enumerate(self.vals)]
        self.create_polygon([1, h] + [c for p in pts for c in p] + [w - 1, h], fill=mix(self.color, "#FFFFFF", 0.86), outline="")
        self.create_line([c for p in pts for c in p], fill=self.color, width=2, smooth=True)


# ---------------------------------------------------------------- Raster der gefundenen IP-Adressen
class IPGrid(tk.Canvas):
    CW, CH, GAP = 168, 64, 10

    def __init__(self, master, on_toggle):
        super().__init__(master, height=100, bg="white", highlightthickness=0, bd=0)
        self.cells, self.sel, self.on_toggle, self.boxes = [], set(), on_toggle, []
        self.bind("<Configure>", lambda e: self.draw())
        self.bind("<Button-1>", self._click)
        self.bind("<Motion>", self._hover)
        self.hov = None

    def set(self, cells, sel):
        self.cells, self.sel = cells, sel
        self.draw()

    def draw(self):
        self.delete("all")
        w = max(300, self.winfo_width())
        cols = max(1, (w + self.GAP) // (self.CW + self.GAP))
        self.boxes = []
        for i, c in enumerate(self.cells):
            r, k = divmod(i, cols)
            x, y = k * (self.CW + self.GAP), r * (self.CH + self.GAP)
            self.boxes.append((x, y, x + self.CW, y + self.CH, c))
            s = c["ip"] in self.sel
            watched = c.get("ueberwacht")
            if not c["belegt"]:
                rounded_poly(self, x, y, x + self.CW, y + self.CH, 12, fill="#F4F7FC", outline="")
                self.create_text(x + 14, y + self.CH / 2, text=f".{c['n']}", anchor="w", fill="#9AA9C0", font=(FONT, 12, "bold"))
                self.create_text(x + self.CW - 14, y + self.CH / 2, text="frei", anchor="e", fill="#9AA9C0", font=(FONT, 10))
                continue
            fill = C["okbg"] if watched else C["sky"] if s else ("#F7FAFF" if self.hov == i else "white")
            out = "#9ADBB8" if watched else C["blue"] if s else C["line"]
            rounded_poly(self, x, y, x + self.CW, y + self.CH, 12, fill=out, outline="")
            rounded_poly(self, x + (2 if s else 1), y + (2 if s else 1), x + self.CW - (2 if s else 1), y + self.CH - (2 if s else 1), 11,
                         fill=fill, outline="")
            self.create_oval(x + 12, y + 14, x + 22, y + 24, fill=C["ok"], outline="")
            self.create_text(x + 30, y + 19, text=f".{c['n']}", anchor="w", fill=C["ink"], font=(FONT, 12, "bold"))
            nm = c.get("name") or "(ohne Namen)"
            self.create_text(x + 12, y + 40, text=nm if len(nm) < 24 else nm[:23] + "…", anchor="w", fill=C["mu"], font=(FONT, 9))
            if watched:
                self.create_text(x + self.CW - 10, y + 19, text="überwacht", anchor="e", fill=C["ok"], font=(FONT, 8, "bold"))
            elif s:
                self.create_oval(x + self.CW - 26, y + 10, x + self.CW - 8, y + 28, fill=C["blue"], outline="")
                self.create_line(x + self.CW - 22, y + 19, x + self.CW - 18, y + 23, x + self.CW - 12, y + 14, fill="white", width=2)
            if c.get("mac"):
                self.create_text(x + 12, y + 54, text=c["mac"], anchor="w", fill="#8C9BB4", font=("Consolas", 8))
        rows = (len(self.cells) + cols - 1) // cols
        self.configure(height=max(60, rows * (self.CH + self.GAP)))

    def _at(self, e):
        for i, (x0, y0, x1, y1, c) in enumerate(self.boxes):
            if x0 <= e.x <= x1 and y0 <= e.y <= y1:
                return i
        return None

    def _hover(self, e):
        i = self._at(e)
        if i != self.hov:
            self.hov = i
            ok = i is not None and self.boxes[i][4]["belegt"] and not self.boxes[i][4].get("ueberwacht")
            self.configure(cursor="hand2" if ok else "")
            self.draw()

    def _click(self, e):
        i = self._at(e)
        if i is None:
            return
        c = self.boxes[i][4]
        if c["belegt"] and not c.get("ueberwacht"):
            self.on_toggle(c["ip"])
