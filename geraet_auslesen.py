#!/usr/bin/env python3
"""Geraet auslesen - Webviewer
Liest ein Geraet im Netzwerk anhand der IP-Adresse aus:
Ping/TTL, Hostname, MAC (ARP), offene Ports, Banner, HTTP/HTTPS-Infos, Zertifikat.
Nur Python-Standardbibliothek. Start: python geraet_auslesen.py  -> Browser oeffnet sich.
Nur fuer eigene Geraete/Netze verwenden.
"""
import concurrent.futures as cf
import ipaddress
import json
import platform
import re
import socket
import ssl
import subprocess
import threading
import time
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

HOST, PORT = "127.0.0.1", 8765
IS_WIN = platform.system().lower() == "windows"
NOWIN = subprocess.CREATE_NO_WINDOW if IS_WIN else 0

PORTS = {
    21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP",
    110: "POP3", 111: "RPC", 135: "MS-RPC", 139: "NetBIOS", 143: "IMAP",
    161: "SNMP(TCP)", 443: "HTTPS", 445: "SMB", 515: "LPD", 554: "RTSP",
    631: "IPP", 993: "IMAPS", 1883: "MQTT", 1900: "UPnP", 3306: "MySQL",
    3389: "RDP", 5000: "HTTP-Alt", 5001: "HTTP-Alt", 5357: "WSD",
    5432: "PostgreSQL", 5900: "VNC", 8000: "HTTP-Alt", 8008: "HTTP-Alt",
    8080: "HTTP-Alt", 8096: "Emby/Jellyfin", 8443: "HTTPS-Alt",
    8554: "RTSP-Alt", 9100: "JetDirect", 32400: "Plex",
}


def run(cmd, timeout=6):
    try:
        r = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout,
                           creationflags=NOWIN, errors="replace")
        return r.stdout + r.stderr
    except Exception as e:
        return ""


def do_ping(ip):
    if IS_WIN:
        out = run(["ping", "-n", "2", "-w", "1000", ip], 8)
    else:
        out = run(["ping", "-c", "2", "-W", "1", ip], 8)
    ttl = re.search(r"ttl[=:](\d+)", out, re.I)
    ms = re.findall(r"(?:Zeit|time)[=<]\s*([\d.,]+)\s*ms", out, re.I)
    alive = bool(ttl)
    res = {"erreichbar": alive}
    if ttl:
        t = int(ttl.group(1))
        res["ttl"] = t
        res["os_tipp"] = ("Linux/Unix/Android/iOS" if t <= 64 else
                          "Windows" if t <= 128 else "Netzwerkgerät oder eingebettetes Gerät (Router, Switch, Smart-Home)")
    if ms:
        res["ping_ms"] = ms[-1].replace(",", ".")
    return res


def get_mac(ip):
    out = run(["arp", "-a", ip]) if IS_WIN else run(["ip", "neigh", "show", ip])
    if not out.strip() or "mac" not in out.lower() and not re.search(r"[0-9a-f]{2}[:-]", out, re.I):
        out += run(["arp", "-n", ip])
    m = re.search(r"((?:[0-9a-f]{2}[:-]){5}[0-9a-f]{2})", out, re.I)
    if m:
        mac = m.group(1).lower().replace("-", ":")
        return mac
    return None


def get_hostname(ip):
    try:
        return socket.gethostbyaddr(ip)[0]
    except Exception:
        pass
    if IS_WIN:
        out = run(["nbtstat", "-A", ip], 6)
        m = re.search(r"^\s*(\S+)\s+<00>\s+UNIQUE", out, re.M)
        if m:
            return m.group(1) + " (NetBIOS)"
    return None


def probe_port(ip, port, timeout=0.8):
    try:
        s = socket.create_connection((ip, port), timeout=timeout)
    except Exception:
        return None
    info = {"port": port, "dienst": PORTS.get(port, "?"), "banner": ""}
    try:
        s.settimeout(1.5)
        if port in (80, 8000, 8008, 8080, 5000, 5001, 8096, 32400, 631):
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: %s\r\nUser-Agent: GeraetAuslesen\r\n\r\n" % ip.encode())
            data = s.recv(2048).decode("latin-1", "replace")
            info["banner"] = data
        elif port in (443, 8443, 993):
            ctx = ssl.create_default_context()
            ctx.check_hostname = False
            ctx.verify_mode = ssl.CERT_NONE
            with ctx.wrap_socket(s, server_hostname=ip) as ss:
                info["tls"] = ss.version()
                der = ss.getpeercert(binary_form=True)
                if der:
                    info["zertifikat"] = cert_summary(der)
                if port != 993:
                    ss.sendall(b"HEAD / HTTP/1.0\r\nHost: %s\r\n\r\n" % ip.encode())
                    info["banner"] = ss.recv(2048).decode("latin-1", "replace")
        else:
            try:
                info["banner"] = s.recv(512).decode("latin-1", "replace")
            except Exception:
                pass
    except Exception:
        pass
    finally:
        try:
            s.close()
        except Exception:
            pass
    info["banner"] = info["banner"].strip()[:600]
    return info


def cert_summary(der):
    """Einfache Extraktion von CN/Aussteller ohne Zusatzpakete."""
    try:
        pem = ssl.DER_cert_to_PEM_cert(der)
        import tempfile, os
        with tempfile.NamedTemporaryFile("w", suffix=".pem", delete=False) as f:
            f.write(pem)
            p = f.name
        try:
            d = ssl._ssl._test_decode_cert(p)
        finally:
            os.unlink(p)
        subj = " ".join("=".join(x) for r in d.get("subject", []) for x in r)
        iss = " ".join("=".join(x) for r in d.get("issuer", []) for x in r)
        return {"subject": subj, "issuer": iss, "gueltig_bis": d.get("notAfter", "")}
    except Exception:
        return {}


def http_title(banner_port_info, ip):
    """Seitentitel per GET holen."""
    for p in banner_port_info:
        if p["port"] in (80, 8080, 8000, 5000, 8096, 32400, 443, 8443):
            https = p["port"] in (443, 8443)
            try:
                ctx = ssl._create_unverified_context() if https else None
                import urllib.request
                req = urllib.request.Request(
                    f"{'https' if https else 'http'}://{ip}:{p['port']}/",
                    headers={"User-Agent": "GeraetAuslesen"})
                with urllib.request.urlopen(req, timeout=3, context=ctx) as r:
                    body = r.read(60000).decode("utf-8", "replace")
                m = re.search(r"<title[^>]*>(.*?)</title>", body, re.I | re.S)
                if m:
                    p["titel"] = re.sub(r"\s+", " ", m.group(1)).strip()[:150]
            except Exception:
                pass


# ---------------------------------------------------------------- Zusatzinfos
import urllib.request
import xml.etree.ElementTree as ET


def _len(n):
    if n < 128:
        return bytes([n])
    if n < 256:
        return b"\x81" + bytes([n])
    return b"\x82" + n.to_bytes(2, "big")


def _tlv(t, v):
    return bytes([t]) + _len(len(v)) + v


def _oid(s):
    p = [int(x) for x in s.split(".")]
    out = bytes([p[0] * 40 + p[1]])
    for n in p[2:]:
        b = [n & 0x7F]
        n >>= 7
        while n:
            b.append(0x80 | (n & 0x7F))
            n >>= 7
        out += bytes(reversed(b))
    return out


def _read(d, i):
    tag = d[i]
    l = d[i + 1]
    i += 2
    if l & 0x80:
        k = l & 0x7F
        l = int.from_bytes(d[i:i + k], "big")
        i += k
    return tag, d[i:i + l], i + l


def _items(d):
    out, i = [], 0
    while i < len(d):
        t, v, i = _read(d, i)
        out.append((t, v))
    return out


def _dec_oid(v):
    parts = [v[0] // 40, v[0] % 40]
    n = 0
    for b in v[1:]:
        n = (n << 7) | (b & 0x7F)
        if not b & 0x80:
            parts.append(n)
            n = 0
    return ".".join(map(str, parts))


SNMP_OIDS = {
    "1.3.6.1.2.1.1.1.0": "Beschreibung", "1.3.6.1.2.1.1.2.0": "Objekt-ID",
    "1.3.6.1.2.1.1.3.0": "Laufzeit", "1.3.6.1.2.1.1.4.0": "Kontakt",
    "1.3.6.1.2.1.1.5.0": "Name", "1.3.6.1.2.1.1.6.0": "Standort",
}


def snmp_get(ip, community="public"):
    try:
        vb = b"".join(_tlv(0x30, _tlv(6, _oid(o)) + b"\x05\x00") for o in SNMP_OIDS)
        pdu = _tlv(0xA0, _tlv(2, b"\x01") + _tlv(2, b"\x00") + _tlv(2, b"\x00") + _tlv(0x30, vb))
        msg = _tlv(0x30, _tlv(2, b"\x01") + _tlv(4, community.encode()) + pdu)
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.2)
        s.sendto(msg, (ip, 161))
        data, _ = s.recvfrom(8192)
        s.close()
        _, val, _ = _read(data, 0)
        items = _items(val)
        pitems = _items(items[2][1])
        res = {}
        for _, v in _items(pitems[3][1]):
            (_, ov), (vt, vv) = _items(v)[:2]
            name = SNMP_OIDS.get(_dec_oid(ov))
            if not name or vt in (0x80, 0x81, 0x82, 5):
                continue
            if vt == 4:
                res[name] = vv.decode("utf-8", "replace").strip()
            elif vt == 6:
                res[name] = _dec_oid(vv)
            else:
                n = int.from_bytes(vv, "big")
                res[name] = (dur_s(n // 100) if vt == 0x43 else str(n))
        return res or None
    except Exception:
        return None


def dur_s(sec):
    d, r = divmod(int(sec), 86400)
    h, r = divmod(r, 3600)
    return f"{d} Tage {h} Std {r // 60} Min"


def upnp_info(ip):
    locs = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(0.7)
        s.sendto(b'M-SEARCH * HTTP/1.1\r\nHOST: 239.255.255.250:1900\r\nMAN: "ssdp:discover"\r\n'
                 b'MX: 1\r\nST: ssdp:all\r\n\r\n', (ip, 1900))
        t0 = time.time()
        while time.time() - t0 < 1.6:
            try:
                data, _ = s.recvfrom(4096)
            except socket.timeout:
                break
            m = re.search(r"location:\s*(\S+)", data.decode("latin-1"), re.I)
            if m and m.group(1) not in locs:
                locs.append(m.group(1))
        s.close()
    except Exception:
        pass
    for u in (f"http://{ip}:49000/tr64desc.xml", f"http://{ip}:49000/igddesc.xml"):
        if u not in locs:
            locs.append(u)
    out = []
    for u in locs[:5]:
        if ip not in u:
            continue
        try:
            with urllib.request.urlopen(u, timeout=2) as r:
                root = ET.fromstring(r.read(200000))
            for el in root.iter():
                el.tag = el.tag.split("}")[-1]
            dev = root.find("device")
            if dev is None:
                continue
            info = {}
            for k, label in (("friendlyName", "Name"), ("manufacturer", "Hersteller"),
                             ("modelName", "Modell"), ("modelNumber", "Modellnummer"),
                             ("modelDescription", "Beschreibung"), ("serialNumber", "Seriennummer"),
                             ("deviceType", "Typ"), ("UDN", "UDN")):
                e = dev.find(k)
                if e is not None and e.text:
                    info[label] = e.text.strip()
            if info and info not in out:
                out.append(info)
        except Exception:
            pass
    return out


def _dns_name(d, off):
    labels, jumped, end = [], False, off
    for _ in range(40):
        l = d[off]
        if l == 0:
            off += 1
            break
        if l & 0xC0 == 0xC0:
            ptr = ((l & 0x3F) << 8) | d[off + 1]
            if not jumped:
                end = off + 2
            jumped = True
            off = ptr
            continue
        labels.append(d[off + 1:off + 1 + l].decode("utf-8", "replace"))
        off += 1 + l
    return ".".join(labels), (end if jumped else off)


def _mdns_query(ip, name):
    q = b"".join(bytes([len(x)]) + x.encode() for x in name.split(".")) + b"\x00"
    pkt = b"\x00\x00\x00\x00\x00\x01\x00\x00\x00\x00\x00\x00" + q + b"\x00\x0c\x80\x01"
    names = []
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.settimeout(1.0)
        s.sendto(pkt, (ip, 5353))
        data, _ = s.recvfrom(4096)
        s.close()
        an = int.from_bytes(data[6:8], "big")
        off = 12
        for _ in range(int.from_bytes(data[4:6], "big")):
            _, off = _dns_name(data, off)
            off += 4
        for _ in range(an):
            _, off = _dns_name(data, off)
            typ = int.from_bytes(data[off:off + 2], "big")
            rl = int.from_bytes(data[off + 8:off + 10], "big")
            off += 10
            if typ == 12:
                n, _ = _dns_name(data, off)
                names.append(n)
            off += rl
    except Exception:
        pass
    return names


def mdns_info(ip):
    names = _mdns_query(ip, ".".join(reversed(ip.split("."))) + ".in-addr.arpa")
    names += _mdns_query(ip, "_services._dns-sd._udp.local")
    return list(dict.fromkeys(names))


def netbios_info(ip):
    if not IS_WIN:
        return []
    out = run(["nbtstat", "-A", ip], 6)
    res = []
    for m in re.finditer(r"^\s*(\S+)\s+<(\w\w)>\s+(UNIQUE|GROUP|EINDEUTIG|GRUPPE)", out, re.M | re.I):
        n, code, kind = m.group(1), m.group(2), m.group(3).upper()
        role = {"00": "Computer" if kind.startswith(("U", "E")) else "Arbeitsgruppe/Domäne",
                "20": "Dateiserver", "03": "Nachrichtendienst", "1C": "Domänencontroller"}.get(code, code)
        res.append(f"{n} ({role})")
    return list(dict.fromkeys(res))


_vendor_cache = {}


def mac_vendor(mac):
    if mac in _vendor_cache:
        return _vendor_cache[mac]
    v = None
    try:
        req = urllib.request.Request("https://api.macvendors.com/" + mac,
                                     headers={"User-Agent": "GeraetAuslesen"})
        with urllib.request.urlopen(req, timeout=3) as r:
            v = r.read(200).decode("utf-8", "replace").strip()
    except Exception:
        pass
    if v:
        _vendor_cache[mac] = v
    return v


VENDOR_TIPPS = [
    (r"\bamazon\b", "Amazon-Gerät (Echo/Alexa, Fire TV, Kindle, Ring, Blink)"),
    (r"\bapple\b", "Apple-Gerät (iPhone, iPad, Mac, Apple TV, HomePod)"),
    (r"\bsamsung\b", "Samsung-Gerät (Smartphone, TV, Haushaltsgerät)"),
    (r"\bgoogle\b|\bnest\b", "Google-Gerät (Nest, Chromecast, Pixel)"),
    (r"\bavm\b", "AVM-Gerät (Fritzbox, Repeater, Powerline)"),
    (r"\bsonos\b", "Sonos-Lautsprecher"),
    (r"philips lighting|signify", "Philips Hue (Smart-Home-Beleuchtung)"),
    (r"espressif", "ESP32/ESP8266 (Smart-Home- oder Bastel-Gerät)"),
    (r"raspberry", "Raspberry Pi"),
    (r"tp-?link", "TP-Link-Gerät (Router, Steckdose, Kamera)"),
    (r"xiaomi|roborock", "Xiaomi/Roborock-Gerät (Smart-Home, Saugroboter)"),
    (r"huawei|honor", "Huawei/Honor-Gerät"),
    (r"\bsony\b", "Sony-Gerät (TV, PlayStation, Kamera)"),
    (r"nintendo", "Nintendo-Konsole"),
    (r"microsoft", "Microsoft-Gerät (Xbox, Surface, PC)"),
    (r"\blg\b", "LG-Gerät (TV, Haushaltsgerät)"),
    (r"brother|canon|epson|lexmark|kyocera|xerox", "Drucker/Scanner"),
    (r"hewlett|\bhp\b", "HP-Gerät (PC oder Drucker)"),
    (r"synology|qnap|western digital", "NAS / Speicher"),
    (r"ubiquiti|netgear|d-link|\basus\b|mikrotik|zyxel|devolo", "Netzwerkgerät (Router, Switch, Access Point)"),
    (r"\bintel\b|realtek|\bmsi\b|gigabyte|dell|lenovo", "PC / Notebook (Netzwerkkarte)"),
    (r"hikvision|dahua|reolink|axis comm", "Überwachungskamera"),
    (r"shelly|allterco|tuya|sonoff|itead", "Smart-Home-Schalter/Steckdose"),
]
HOST_TIPPS = [
    (r"^(echo|amazon|kindle|fire|alexa)", "Amazon-Gerät (Echo/Alexa, Fire TV, Kindle)"),
    (r"iphone|ipad|macbook|imac|apple-?tv|homepod", "Apple-Gerät"),
    (r"galaxy|samsung", "Samsung-Gerät"),
    (r"android|pixel|chromecast", "Android / Google-Gerät"),
    (r"^esp[-_0-9]|tasmota|shelly", "Smart-Home-Gerät (ESP/Shelly/Tasmota)"),
    (r"raspberry|^pi-?", "Raspberry Pi"),
    (r"diskstation|synology|nas", "NAS"),
    (r"printer|drucker|^npi|^brw|^epson", "Drucker"),
    (r"^desktop-|^laptop-|-pc$", "Windows-PC / Notebook"),
]


def typ_tipp(res):
    ports = {p["port"] for p in res.get("ports", [])}
    hn = re.sub(r"\.(fritz\.box|local|lan|home|localdomain)$", "", (res.get("hostname") or ""), flags=re.I)
    txt = " ".join([hn, " ".join(res.get("server", [])),
                    json.dumps(res.get("upnp", []), ensure_ascii=False),
                    json.dumps(res.get("snmp") or {}, ensure_ascii=False),
                    res.get("hersteller") or ""]).lower()
    t = []
    ven = (res.get("hersteller") or "").lower()
    for pat, tip in VENDOR_TIPPS:
        if ven and re.search(pat, ven) and tip not in t:
            t.append(tip)
    host = hn.lower()
    for pat, tip in HOST_TIPPS:
        if host and re.search(pat, host) and not any(tip.split(" ")[0] == x.split(" ")[0] for x in t):
            t.append(tip)
    if ports & {9100, 515, 631} or "printer" in txt or "drucker" in txt:
        t.append("Drucker")
    if 554 in ports or 8554 in ports or "camera" in txt or "kamera" in txt:
        t.append("Kamera / Videostream")
    if ports & {135, 139, 445, 3389} and res.get("os_tipp", "").startswith("Windows") and not any(x.startswith("Windows") for x in t):
        t.append("Windows-PC")
    elif 445 in ports and 22 in ports:
        t.append("NAS / Linux-Server")
    if "fritz" in txt or "igd" in txt or (53 in ports and ports & {80, 443}):
        t.append("Router / Gateway")
    if 32400 in ports:
        t.append("Plex-Medienserver")
    if 8096 in ports or "emby" in txt or "jellyfin" in txt:
        t.append("Emby/Jellyfin-Medienserver")
    if 1883 in ports:
        t.append("MQTT / Smart-Home")
    if 5900 in ports:
        t.append("VNC-Fernzugriff")
    if ("apple" in txt or "airplay" in txt) and not any(x.startswith("Apple") for x in t):
        t.append("Apple-Gerät")
    if ("android" in txt or "google" in txt or "chromecast" in txt) and not any(x.startswith(("Android", "Google")) for x in t):
        t.append("Android / Google-Gerät")
    if not t and res.get("mac_privat"):
        t.append("vermutlich Smartphone/Tablet (private MAC)")
    return t


# ---------------------------------------------------------------- Geraete sinnvoll benennen
def meaningless_host(h):
    """True, wenn der Hostname nichts aussagt (leer, MAC-artig, z. B. CLO-bc744b7f84d9 oder ESP_A1B2C3)."""
    h = (h or "").split(".")[0].strip().lower()
    return (not h or h in ("localhost", "unknown", "(null)") or
            bool(re.fullmatch(r"[a-z]{1,6}[-_][0-9a-f]{6,16}", h)) or
            bool(re.fullmatch(r"[0-9a-f:_-]{8,}", h)) or bool(re.search(r"[0-9a-f]{12}", h)))


def kurz_hersteller(v):
    v = re.sub(r"[,.()]", " ", v or "")
    v = re.sub(r"\b(inc|ltd|co|corp|corporation|gmbh|ag|llc|limited|company|technologies|technology|"
               r"electronics|electronic|international|intl|group|smart|trading|kg|sa|bv|oy)\b", " ", v, flags=re.I)
    return " ".join(v.split()[:2])


def auto_name(hostname, vendor, tips):
    """Echter Hostname, wenn er etwas aussagt - sonst Typ + Hersteller, z. B. 'Smart-Home-Schalter/Steckdose (Tuya)'."""
    h = (hostname or "").split(".")[0].strip()
    if not meaningless_host(h):
        return h
    ven = kurz_hersteller(vendor)
    tip = (tips[0] if tips else "").split(" (")[0].strip()
    if tip and ven and ven.lower().split()[0] not in tip.lower():
        return f"{tip} ({ven})"
    if tip:
        return tip
    if ven:
        return f"{ven}-Gerät"
    return h


def friendly_name(hostname, vendor):
    return auto_name(hostname, vendor, typ_tipp({"hostname": hostname or "", "hersteller": vendor or ""}))



def scan_device(ip):
    t0 = time.time()
    res = {"ip": ip}
    res.update(do_ping(ip))
    res["hostname"] = get_hostname(ip)
    mac = get_mac(ip)
    res["mac"] = mac
    if mac:
        res["oui"] = mac[:8].upper()
    with cf.ThreadPoolExecutor(60) as ex:
        found = [r for r in ex.map(lambda p: probe_port(ip, p), PORTS) if r]
    found.sort(key=lambda x: x["port"])
    http_title(found, ip)
    res["ports"] = found
    servers = []
    for pt in found:
        for m in re.finditer(r"^Server:\s*(.+)$", pt.get("banner", ""), re.M | re.I):
            if m.group(1).strip() not in servers:
                servers.append(m.group(1).strip())
    res["server"] = servers
    with cf.ThreadPoolExecutor(5) as ex:
        f_snmp = ex.submit(snmp_get, ip)
        f_upnp = ex.submit(upnp_info, ip)
        f_mdns = ex.submit(mdns_info, ip)
        f_nb = ex.submit(netbios_info, ip)
        f_ven = ex.submit(mac_vendor, mac) if mac else None
    res["snmp"] = f_snmp.result()
    res["upnp"] = f_upnp.result()
    res["mdns"] = f_mdns.result()
    res["netbios"] = f_nb.result()
    res["hersteller"] = f_ven.result() if f_ven else None
    res["mac_privat"] = bool(mac and int(mac[1], 16) & 2)
    res["typ_tipp"] = typ_tipp(res)
    # TTL 255 haben auch viele Steckdosen, Kameras und Konsolen - nicht automatisch ein Router
    if res.get("ttl", 0) > 128 and res["typ_tipp"] and not any("Router" in x for x in res["typ_tipp"]):
        res["os_tipp"] = "Eingebettetes Gerät (TTL %d), kein Router" % res["ttl"]
    res["auto_name"] = auto_name(res.get("hostname"), res.get("hersteller"), res["typ_tipp"])
    res["dauer_s"] = round(time.time() - t0, 1)
    if not res["erreichbar"] and not found:
        res["hinweis"] = ("Keine Antwort. Geraet aus, andere IP/anderes Netz, oder Firewall "
                          "blockiert Ping und die geprueften Ports.")
    return res


def sweep(cidr):
    net = ipaddress.ip_network(cidr, strict=False)
    if net.num_addresses > 1024:
        raise ValueError("Netz zu gross (max. /22 = 1024 Adressen)")
    hosts = [str(h) for h in net.hosts()]

    def chk(ip):
        # schneller TCP-Check statt Ping, danach Ping-Fallback
        for p in (80, 443, 22, 445, 135, 8080, 53):
            try:
                socket.create_connection((ip, p), timeout=0.35).close()
                return ip
            except ConnectionRefusedError:
                return ip
            except Exception:
                pass
        if do_ping(ip).get("erreichbar"):
            return ip
        return None

    with cf.ThreadPoolExecutor(100) as ex:
        alive = [h for h in ex.map(chk, hosts) if h]
    out = []
    for ip in alive:
        out.append({"ip": ip, "mac": get_mac(ip), "hostname": get_hostname(ip)})
    return out


def local_conns():
    """Aktive Verbindungen DIESES PCs mit Programmname und Gegenstelle."""
    rows = []
    names = {}
    if IS_WIN:
        for line in run(["tasklist", "/fo", "csv", "/nh"], 15).splitlines():
            parts = [x.strip('"') for x in line.split('","')]
            if len(parts) > 1 and parts[1].isdigit():
                names[parts[1]] = parts[0].strip('"')
        for line in run(["netstat", "-ano", "-p", "TCP"], 15).splitlines():
            m = re.match(r"\s*TCP\s+(\S+)\s+(\S+)\s+(\S+)\s+(\d+)", line)
            if m and m.group(3) in ("ESTABLISHED", "SYN_SENT", "TIME_WAIT"):
                rows.append((m.group(4), m.group(1), m.group(2), m.group(3)))
    else:
        for line in run(["ss", "-tnpH"], 15).splitlines():
            c = line.split()
            if len(c) >= 5:
                pm = re.search(r'\("([^"]+)",pid=(\d+)', line)
                pid = pm.group(2) if pm else "?"
                if pm:
                    names[pid] = pm.group(1)
                rows.append((pid, c[3], c[4], c[0]))
    out, cache = [], {}

    def rdns(ip):
        if ip not in cache:
            try:
                cache[ip] = socket.gethostbyaddr(ip)[0]
            except Exception:
                cache[ip] = ""
        return cache[ip]

    ips = set()
    for pid, loc, rem, st in rows:
        ip = rem.rsplit(":", 1)[0].strip("[]")
        if ip not in ("127.0.0.1", "::1", "0.0.0.0", "::", "*"):
            ips.add(ip)
    with cf.ThreadPoolExecutor(30) as ex:
        list(ex.map(rdns, list(ips)[:150]))
    for pid, loc, rem, st in rows:
        ip, _, port = rem.rpartition(":")
        ip = ip.strip("[]")
        if ip in ("127.0.0.1", "::1", "0.0.0.0", "::", "*"):
            continue
        out.append({"programm": names.get(pid, "PID " + pid), "pid": pid,
                    "ziel": rem, "domain": cache.get(ip, ""), "status": st})
    out.sort(key=lambda r: (r["programm"].lower(), r["ziel"]))
    return out


HTML = r"""<!doctype html><html lang="de"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Gerät auslesen</title>
<style>
:root{--bg:#10151c;--card:#1a222d;--ac:#3d8bff;--tx:#e6edf5;--mu:#8b9bb0;--ok:#3ecf8e;--bad:#ff6b6b}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:15px system-ui,Segoe UI,sans-serif}
header{padding:18px 24px;border-bottom:1px solid #263243;font-size:20px;font-weight:600}
main{max-width:980px;margin:0 auto;padding:20px}
.card{background:var(--card);border-radius:10px;padding:16px;margin-bottom:16px}
input{background:#0e131a;border:1px solid #2c3a4d;color:var(--tx);padding:10px 12px;border-radius:8px;font-size:16px;width:260px}
button{background:var(--ac);color:#fff;border:0;padding:10px 18px;border-radius:8px;font-size:15px;cursor:pointer;margin-left:6px}
button.s{background:#2c3a4d}button:disabled{opacity:.5}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:7px 8px;border-bottom:1px solid #263243;vertical-align:top}
th{color:var(--mu);font-weight:500;width:160px}
.ok{color:var(--ok)}.bad{color:var(--bad)}.mu{color:var(--mu)}
pre{white-space:pre-wrap;background:#0e131a;padding:8px;border-radius:6px;margin:4px 0 0;font-size:12px;color:#b8c6d8}
a{color:var(--ac);cursor:pointer}
</style></head><body>
<header>🔍 Gerät auslesen</header><main>
<div class="card">
<input id="ip" placeholder="IP-Adresse, z. B. 192.168.178.1" autofocus>
<button id="go">Auslesen</button>
<button class="s" id="sw">Netz durchsuchen</button>
<button class="s" id="cn">Verbindungen dieses PCs</button>
<div class="mu" style="margin-top:8px">Netz durchsuchen: z. B. <code>192.168.178.0/24</code> in das Feld eintragen.</div>
</div>
<div id="out"></div></main>
<script>
const $=s=>document.querySelector(s),out=$('#out');
const esc=s=>String(s??'').replace(/[&<>]/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;'}[c]));
async function call(url){const r=await fetch(url);const j=await r.json();if(j.fehler)throw new Error(j.fehler);return j}
$('#go').onclick=async()=>{const ip=$('#ip').value.trim();if(!ip)return;
 $('#go').disabled=true;out.innerHTML='<div class="card">Lese '+esc(ip)+' aus …</div>';
 try{show(await call('/api/scan?ip='+encodeURIComponent(ip)))}catch(e){out.innerHTML='<div class="card bad">'+esc(e.message)+'</div>'}
 $('#go').disabled=false};
$('#sw').onclick=async()=>{const n=$('#ip').value.trim();if(!n)return;
 $('#sw').disabled=true;out.innerHTML='<div class="card">Durchsuche '+esc(n)+' …</div>';
 try{const j=await call('/api/sweep?net='+encodeURIComponent(n));
  out.innerHTML='<div class="card"><b>'+j.geraete.length+' Geräte gefunden</b><table><tr><th>IP</th><th>Hostname</th><th>MAC</th></tr>'+
  j.geraete.map(g=>`<tr><td><a onclick="pick('${esc(g.ip)}')">${esc(g.ip)}</a></td><td>${esc(g.hostname||'')}</td><td>${esc(g.mac||'')}</td></tr>`).join('')+'</table></div>'}
 catch(e){out.innerHTML='<div class="card bad">'+esc(e.message)+'</div>'}
 $('#sw').disabled=false};
$('#cn').onclick=async()=>{out.innerHTML='<div class="card">Lese Verbindungen …</div>';
 try{const j=await call('/api/conns');
  out.innerHTML='<div class="card"><b>'+j.verbindungen.length+' Verbindungen (dieser PC)</b><div class="mu">Domain = Rückwärtsauflösung der Ziel-IP, bei CDNs oft nur ein Anbietername.</div><table><tr><th>Programm</th><th>Ziel</th><th>Domain</th><th>Status</th></tr>'+
  j.verbindungen.map(g=>`<tr><td>${esc(g.programm)}</td><td>${esc(g.ziel)}</td><td>${esc(g.domain)}</td><td>${esc(g.status)}</td></tr>`).join('')+'</table></div>'}
 catch(e){out.innerHTML='<div class="card bad">'+esc(e.message)+'</div>'}};
function pick(ip){$('#ip').value=ip;$('#go').click()}
$('#ip').addEventListener('keydown',e=>{if(e.key==='Enter')$('#go').click()});
const kv=o=>o?Object.entries(o).map(([k,v])=>'<span class="mu">'+esc(k)+':</span> '+esc(v)).join('<br>'):'';
function show(d){
 let h='<div class="card"><table>';
 const row=(k,v)=>v?`<tr><th>${k}</th><td>${v}</td></tr>`:'';
 h+=row('IP',esc(d.ip));
 h+=row('Status',d.erreichbar?'<span class="ok">● erreichbar</span>':'<span class="bad">● keine Ping-Antwort</span>');
 h+=row('Antwortzeit',d.ping_ms&&esc(d.ping_ms)+' ms');
 h+=row('TTL / System-Tipp',d.ttl&&esc(d.ttl)+' → '+esc(d.os_tipp));
 h+=row('Hostname',esc(d.hostname||''));
 h+=row('MAC-Adresse',esc(d.mac||'')+(d.mac?` <span class="mu">(Hersteller: OUI ${esc(d.oui)} – <a target="_blank" href="https://maclookup.app/search/result?mac=${encodeURIComponent(d.mac)}">nachschlagen</a>)</span>`:''));
 h+=row('Hersteller',esc(d.hersteller||'')+(d.mac_privat?' <span class="mu">(zufällige/private MAC, z. B. Smartphone)</span>':''));
 h+=row('Geräte-Tipp','<b>'+esc((d.typ_tipp||[]).join(', '))+'</b>');h+=row('Erkannter Name','<b>'+esc(d.auto_name||'')+'</b>');
 h+=row('Webserver',esc((d.server||[]).join(' | ')));
 h+=row('mDNS / Bonjour',esc((d.mdns||[]).join(', ')));
 h+=row('NetBIOS',esc((d.netbios||[]).join(', ')));
 h+=row('SNMP',kv(d.snmp));
 (d.upnp||[]).forEach((u,i)=>{h+=row('UPnP / Gerätebeschreibung',kv(u))});
 h+=row('Hinweis',esc(d.hinweis||''));
 h+=row('Dauer',esc(d.dauer_s)+' s');
 h+='</table></div>';
 h+='<div class="card"><b>Offene Ports ('+d.ports.length+')</b><table>';
 for(const p of d.ports){
  h+=`<tr><th>${p.port}<br><span class="mu">${esc(p.dienst)}</span></th><td>`;
  if(p.titel)h+='<b>'+esc(p.titel)+'</b><br>';
  if(p.tls)h+='TLS '+esc(p.tls)+'<br>';
  if(p.zertifikat&&p.zertifikat.subject)h+='Zertifikat: '+esc(p.zertifikat.subject)+' <span class="mu">(von '+esc(p.zertifikat.issuer)+', bis '+esc(p.zertifikat.gueltig_bis)+')</span><br>';
  if(p.banner)h+='<pre>'+esc(p.banner)+'</pre>';
  h+='</td></tr>'}
 if(!d.ports.length)h+='<tr><td class="mu">Keine der geprüften Ports offen.</td></tr>';
 h+='</table></div>';
 out.innerHTML=h}
</script></body></html>"""


class H(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def send(self, code, body, ctype="application/json; charset=utf-8"):
        b = body if isinstance(body, bytes) else body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(b)))
        self.end_headers()
        self.wfile.write(b)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        try:
            if u.path == "/":
                return self.send(200, HTML, "text/html; charset=utf-8")
            if u.path == "/api/scan":
                ip = str(ipaddress.ip_address(q.get("ip", [""])[0].strip()))
                return self.send(200, json.dumps(scan_device(ip)))
            if u.path == "/api/conns":
                return self.send(200, json.dumps({"verbindungen": local_conns()}))
            if u.path == "/api/sweep":
                net = q.get("net", [""])[0].strip()
                if "/" not in net:
                    net += "/24"
                return self.send(200, json.dumps({"geraete": sweep(net)}))
            self.send(404, json.dumps({"fehler": "nicht gefunden"}))
        except ValueError as e:
            self.send(200, json.dumps({"fehler": f"Ungültige Eingabe: {e}"}))
        except Exception as e:
            self.send(200, json.dumps({"fehler": str(e)}))


if __name__ == "__main__":
    srv = ThreadingHTTPServer((HOST, PORT), H)
    url = f"http://{HOST}:{PORT}/"
    print("Gerät auslesen läuft auf", url, "(Strg+C beendet)")
    threading.Timer(0.8, lambda: webbrowser.open(url)).start()
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
