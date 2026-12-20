# netip – IP Monitor

Eigenes Windows-Programm (Fenster, ohne Browser, Weiß-Blau, animiert) zur Überwachung von IP-Adressen. Die Überwachung läuft entweder auf dem PC oder dauerhaft auf einem NAS.

## Funktionen
- **Übersicht:** Radar, Online/Offline-Zähler, Datenverkehr (Download/Upload, PC oder Router), „Zuletzt online/offline“ mit Dauer
- **Geräte:** IP, mehrere IPs, Bereiche (`192.168.178.10-30`) oder Netze eintragen. Die Adressliste .1 bis .254 erscheint **erst nach einem Scan**, dort belegte Adressen auswählen und überwachen. Sonst werden nur die gewählten Geräte gezeigt
- **Neue Geräte:** bleiben in der Liste, bis du sie mit „Gesehen“ bestätigst (Überwachen nimmt sie nicht heraus). Geräte werden nach Typ benannt, z. B. „Smart-Home-Schalter/Steckdose (Tuya)“
- **Verlauf:** Minuten, Stunden, Tag, Woche – Erreichbarkeit, Antwortzeit, Download/Upload
- **Protokoll:** Filter, Suche, CSV-Export, Doppelklick öffnet die Geräte-Infos (Ports, Hersteller, Betriebssystem-Tipp, mDNS, SNMP, UPnP …)
- **Töne & Priorität:** Töne getrennt von allem anderen. Vier Stufen (Hoch, Normal, Niedrig, Aus) mit eigenem Ton bei online und offline, Meldung an/aus und Wiederholung des Alarmtons. Jedes Gerät hat zusätzlich eigene Einstellungen (Priorität, Ton online, Ton offline, Meldung). Eigene WAV-Dateien möglich
- **Tray-Symbol bei der Uhr + Mini-Fenster**, Meldungen bei Ausfall und neuen Geräten, Start mit Windows (im Tray)
- **NAS-Modus:** Überwachung läuft auf dem NAS, das Fenster verbindet sich per Adresse und Zugangscode. Push aufs Handy über ntfy

## Starten (Entwicklung)
```
pip install customtkinter pystray pillow
python ip_monitor.py            # Windows-Programm (--tray: nur Symbol, --mini: Mini-Fenster)
python monitor_core.py          # nur Server ohne Fenster (z. B. fürs NAS)
```
Der Server hat beim ersten Start eine Einrichtungsseite für den Zugangscode (mindestens 8 Zeichen). Das Programm läuft nur auf Python 3.9 oder neuer.

## Installation (Windows)
`IP-Monitor-Setup.exe` aus dem Release (installiert ohne Adminrechte, Startmenü „IP Monitor“ und „IP Monitor Mini“, optional Desktop und Autostart). Läuft die Version schon, öffnet ein zweiter Start nur das Fenster; eine ältere Version wird abgelöst.

## NAS (WD My Cloud OS5)
Siehe [`nas/INSTALL-NAS.txt`](nas/INSTALL-NAS.txt). Paketordner in `nas/ipmonitor` (App-Struktur mit `start.sh`/`stop.sh`), zusammengebaut mit `nas/assemble.sh`. Noch nicht auf echter NAS-Hardware getestet.

## Bauen
- **Automatisch:** GitHub → *Actions*. Es entstehen `IP-Monitor.exe`, `IP-Monitor-Setup.exe` und das NAS-Paket, dazu ein Release.
- **Lokal:** `EXE_bauen.bat` (Python nötig) → `dist\IP-Monitor.exe`

## Hinweis
Nur für eigene Geräte und Netzwerke verwenden. Der Zugangscode wird bei HTTP unverschlüsselt übertragen. Für Zugriff übers Internet HTTPS oder ein privates Netz wie Tailscale verwenden. Von außen sind über eine IP keine besuchten Webseiten sichtbar.

## Funk-Umgebung (WLAN und Bluetooth)

Der Reiter „Funk-Umgebung“ zeigt WLAN-Netze und Bluetooth-Geräte in Reichweite, auch ohne Verbindung, mit Signalstärke, grober Entfernung, Hersteller und Kanal.
Neue Funkgeräte werden gemeldet, einzelne Geräte lassen sich überwachen (Meldung und Ton bei „in Reichweite“ / „außer Reichweite“).
Gesucht wird nur vom PC-Programm (mit WLAN-/Bluetooth-Adapter). Das NAS speichert und überwacht, die Handy-App sucht nie. Geräte, die nur suchen und nichts aussenden, sind nicht sichtbar.
