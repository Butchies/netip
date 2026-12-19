# netip – IP Monitor

Webviewer-Programm (läuft lokal im Browser) zur Überwachung von IP-Adressen und zum Auslesen von Geräten im Netzwerk.
Nur Python-Standardbibliothek, keine Zusatzpakete.

## Funktionen
- **Zwei Ansichten** (Umschalter oben, wird gemerkt): *Karten* (Eintragen in 3 Schritten, Radar, Gerätekarten mit Verlauf, Protokoll) und *Netzkarte* (Befehlszeile, Router-Karte mit Geräteknoten, Statistik, Terminal-Protokoll) – beide hell und animiert
- **Überwachung:** beliebig viele IPs (auch mehrere auf einmal: `10.0.0.1, 10.0.0.5`, Bereich `192.168.178.10-30`, Netz `192.168.178.0/28`), alle parallel geprüft, Status **EIN / AUS**, seit wann, Antwortzeit, Verfügbarkeit in %, Signalton bei Wechsel
- **Datenverkehr:** Download/Upload live (Mbit/s, Verlauf, Summe seit Start) für diesen PC und für das Internet am Router (Fritzbox per UPnP, Port 49000, ohne Anmeldung; Router-IP änderbar). **Alles exportieren (JSON)**: Geräte, Status, Protokoll, Verkehr
- **Neue Geräte:** das Programm durchsucht alle 5 Minuten das Netz. Der erste Scan ist die Basis, alles, was danach neu auftaucht, bleibt in der Liste „Neue Geräte“ stehen, bis du es mit „Gesehen“ bestätigst (steht auch im Protokoll). Geräte werden nach Typ benannt, z. B. „Smart-Home-Schalter/Steckdose (Tuya)“
- **Symbol neben der Uhr + Mini-Fenster:** Linksklick öffnet das kleine Fenster unten rechts, Rechtsklick das Menü (große Ansicht, Scan, Beenden). Das Symbol zeigt grün/rot/blau, Meldungen bei Offline und neuen Geräten. Startmenü: „IP Monitor Mini“
- **IP-Bereich .1 – .254:** Raster aller Adressen eines Netzes (Standard: Netz des Routers), belegte Felder mit Name und MAC markiert, auswählen und mit einem Klick überwachen (Filter: alle / belegt / frei)
- **Zuletzt online / offline:** Liste je Gerät mit Zeitpunkt und Dauer der aktuellen/letzten Online- und Offline-Phase sowie Gesamtzeit online/offline (bleibt nach Neustart erhalten, sortierbar)
- **Verlauf (Diagramme):** Zeitraum **Minuten** (letzte 60 Min), **Stunden** (24 Std), **Tag** (7 Tage), **Woche** (5 Wochen) – Erreichbarkeit in %, Ø Antwortzeit, Download/Upload (Router und PC), je Gerät oder alle; wird dauerhaft gespeichert (`verlauf.json`)
- **Protokoll:** klickbar – öffnet die Gesamtansicht mit Filter (Gerät, EIN/AUS, Suche); Klick auf einen Eintrag öffnet das Gerät. Jeder Wechsel mit Zeitstempel (`%APPDATA%\IP-Monitor\protokoll.csv`), Download als CSV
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

## Installation (Startmenü)
`IP-Monitor-Setup.exe` (Actions-Artifact bzw. Release) installiert ohne Adminrechte nach `%LOCALAPPDATA%\Programs\IP-Monitor`, legt einen Eintrag **IP Monitor** im Startmenü an (Suche: „IP Monitor"), optional Desktop-Verknüpfung und Autostart. Deinstallation über *Einstellungen → Apps* oder Startmenü.
Start über das Startmenü öffnet immer die Oberfläche im Browser; läuft das Programm schon im Hintergrund, wird nur der Browser geöffnet. Beenden: Schaltfläche *Beenden* oben rechts.

## EXE
- **Automatisch:** GitHub → *Actions* → „IP-Monitor.exe bauen“ → Artifact `IP-Monitor`. Bei einem Tag `v1.0` entsteht zusätzlich ein Release mit der EXE.
- **Lokal:** `EXE_bauen.bat` (Python nötig) → `dist\IP-Monitor.exe`

## Hinweis
Nur für eigene Geräte und Netzwerke verwenden. Von außen sind über eine IP keine besuchten Webseiten sichtbar –
dafür braucht es Router-/DNS-Protokolle (z. B. Pi-hole).
