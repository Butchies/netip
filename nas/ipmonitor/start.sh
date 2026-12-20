#!/bin/sh
# Schaltet IP Monitor EIN (wird von der NAS-Oberflaeche beim Einschalten und beim Hochfahren aufgerufen)
APPDIR=$1
[ -z "$APPDIR" ] && APPDIR=$(cd "$(dirname "$0")" && pwd)
LOG=/tmp/debug_apkg
[ -f $LOG ] && echo "APKG_DEBUG: $0 $@" >> $LOG

# Einstellungen (Port usw.) aus ipmonitor.conf
IPM_HOST=0.0.0.0
IPM_PORT=8766
IPM_CERT=
IPM_KEY=
[ -f "$APPDIR/ipmonitor.conf" ] && . "$APPDIR/ipmonitor.conf"

PY=
for p in python3 /usr/bin/python3 /opt/bin/python3; do
    if command -v $p >/dev/null 2>&1; then PY=$(command -v $p); break; fi
done
[ -z "$PY" ] && { echo "IP Monitor: Python 3 fehlt" >> $LOG; exit 1; }

DATA="$APPDIR/data"
mkdir -p "$DATA"
PIDF="$DATA/ipmonitor.pid"
OUT="$DATA/ipmonitor.log"

if [ -f "$PIDF" ] && kill -0 "$(cat "$PIDF")" 2>/dev/null; then
    exit 0                                   # laeuft schon
fi
# Protokolldatei klein halten
[ -f "$OUT" ] && [ "$(wc -c < "$OUT")" -gt 1000000 ] && tail -c 200000 "$OUT" > "$OUT.1" && mv "$OUT.1" "$OUT"

export IPM_DATA="$DATA" IPM_HOST IPM_PORT PYTHONUNBUFFERED=1
[ -n "$IPM_CERT" ] && export IPM_CERT
[ -n "$IPM_KEY" ] && export IPM_KEY
cd "$APPDIR/app" || exit 1
nohup "$PY" monitor_core.py >> "$OUT" 2>&1 &
echo $! > "$PIDF"
exit 0
