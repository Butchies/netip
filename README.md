# netip – IP Monitor

Webviewer-Programm (läuft lokal im Browser) zur Überwachung von IP-Adressen und zum Auslesen von Geräten im Netzwerk.
Nur Python-Standardbibliothek, keine Zusatzpakete.

## Funktionen
- **Überwachung:** beliebig viele IPs, Status **EIN / AUS**, seit wann, Antwortzeit, Verfügbarkeit in %, Signalton bei Wechsel
- **Protokoll:** jeder Wechsel mit Zeitstempel (`%APPDATA%\IP-Monitor\protokoll.csv`), Download als CSV
- **Netz durchsuchen:** z. B. `192.168.178.0/24`, Geräte mit einem Klick zur Überwachung hinzufügen
- **Gerät auslesen:** Ping/TTL, Hostname, MAC + Hersteller, offene Ports, Banner, Webseiten-Titel, Server-Header, Zertifikat,
  SNMP, UPnP (z. B. Fritzbox-Modell), mDNS, NetBIOS, Geräte-Typ-Tipp
- **Verbindungen dieses PCs** (`geraet_auslesen.py`): welches Programm verbindet wohin

## Starten
```
python ip_monitor.py      # Überwachung (Port 8766)
python geraet_auslesen.py # nur Auslesen (Port 8765)
```
oder `start.bat`.

## EXE
- **Automatisch:** GitHub → *Actions* → „IP-Monitor.exe bauen“ → Artifact `IP-Monitor`. Bei einem Tag `v1.0` entsteht zusätzlich ein Release mit der EXE.
- **Lokal:** `EXE_bauen.bat` (Python nötig) → `dist\IP-Monitor.exe`

## Hinweis
Nur für eigene Geräte und Netzwerke verwenden. Von außen sind über eine IP keine besuchten Webseiten sichtbar –
dafür braucht es Router-/DNS-Protokolle (z. B. Pi-hole).
