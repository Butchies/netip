#!/bin/sh
# $1 = entpacktes Paket, $2 = Zielordner der Apps
LOG=/tmp/debug_apkg
[ -f $LOG ] && echo "APKG_DEBUG: $0 $@" >> $LOG
SRC=$1
DST=$2
APP="$DST/ipmonitor"
BACKUP="$DST/ipmonitor_backup"

cp -rf "$SRC" "$DST"
chmod 755 "$APP"/*.sh 2>/dev/null
# Einstellungen und Daten einer frueheren Version zurueckholen
if [ -d "$BACKUP/data" ]; then
    rm -rf "$APP/data"
    mv "$BACKUP/data" "$APP/data"
    [ -f "$BACKUP/ipmonitor.conf" ] && cp -f "$BACKUP/ipmonitor.conf" "$APP/ipmonitor.conf"
    rm -rf "$BACKUP"
fi
mkdir -p "$APP/data"
chmod 700 "$APP/data"
exit 0
