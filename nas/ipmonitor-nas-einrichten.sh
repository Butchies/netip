#!/bin/sh
# IP Monitor auf dem NAS einrichten (per SSH als Benutzer sshd ausfuehren).
# Alles in einer Zeile (per SSH als sshd):
#   wget -qO- https://raw.githubusercontent.com/Butchies/netip/main/nas/ipmonitor-nas-einrichten.sh | sh
# Oder:  sh ipmonitor-nas-einrichten.sh [Zielordner]
# Standard-Zielordner: /mnt/HD/HD_a2/ipmonitor   (Medien/Freigaben werden nicht angefasst)
set -e
DEST="$1"
if [ -z "$DEST" ]; then
    for d in /mnt/HD/HD_a2 /shares/Volume_1/Nas_Prog /mnt/HD/HD_a1; do
        [ -d "$d" ] && [ -w "$d" ] && DEST="$d/ipmonitor" && break
    done
fi
[ -z "$DEST" ] && { echo "Kein beschreibbarer Ordner gefunden, bitte Zielordner angeben"; exit 1; }
URL="https://github.com/Butchies/netip/releases/latest/download/ipmonitor-nas-ordner.tar.gz"
TMP=/tmp/ipmonitor-nas.tar.gz

PY=
for p in python3 /usr/bin/python3 /opt/bin/python3; do
    command -v $p >/dev/null 2>&1 && PY=$(command -v $p) && break
done
[ -z "$PY" ] && { echo "Python 3 nicht gefunden"; exit 1; }

echo "Lade Paket ..."
if command -v wget >/dev/null 2>&1; then wget -q -O "$TMP" "$URL"
elif command -v curl >/dev/null 2>&1; then curl -sL -o "$TMP" "$URL"
else "$PY" -c "import urllib.request,sys;urllib.request.urlretrieve(sys.argv[1],sys.argv[2])" "$URL" "$TMP"; fi

mkdir -p "$DEST"
APP="$DEST/ipmonitor"
if [ -x "$APP/stop.sh" ]; then sh "$APP/stop.sh" "$APP"; fi
# Daten und Einstellungen einer alten Installation behalten
[ -d "$APP/data" ] && mv "$APP/data" "$DEST/data.sicherung"
[ -f "$APP/ipmonitor.conf" ] && cp "$APP/ipmonitor.conf" "$DEST/ipmonitor.conf.sicherung"
tar -xzf "$TMP" -C "$DEST"
[ -d "$DEST/data.sicherung" ] && rm -rf "$APP/data" && mv "$DEST/data.sicherung" "$APP/data"
[ -f "$DEST/ipmonitor.conf.sicherung" ] && mv "$DEST/ipmonitor.conf.sicherung" "$APP/ipmonitor.conf"
rm -f "$TMP"

# nach einem NAS-Neustart wieder starten (falls cron vorhanden)
if command -v crontab >/dev/null 2>&1; then
    ( crontab -l 2>/dev/null | grep -v ipmonitor/start.sh; echo "@reboot sh $APP/start.sh $APP" ) | crontab - 2>/dev/null || true
fi
sh "$APP/start.sh" "$APP"
sleep 2
IP=$(ip route get 1 2>/dev/null | sed -n 's/.* src \([0-9.]*\).*/\1/p')
echo
echo "IP Monitor laeuft. Jetzt im Browser oeffnen und den Zugangscode festlegen:"
echo "  http://${IP:-<NAS-Adresse>}:8766/"
echo "Ausschalten: sh $APP/stop.sh $APP"
echo "Einschalten: sh $APP/start.sh $APP"
