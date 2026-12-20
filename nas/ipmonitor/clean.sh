#!/bin/sh
# Vor einem Update: Daten und Einstellungen sichern
LOG=/tmp/debug_apkg
[ -f $LOG ] && echo "APKG_DEBUG: $0 $@" >> $LOG
APP=$1
BACKUP="$APP/../ipmonitor_backup"
rm -rf "$BACKUP"
mkdir -p "$BACKUP"
[ -d "$APP/data" ] && cp -a "$APP/data" "$BACKUP/data"
[ -f "$APP/ipmonitor.conf" ] && cp -f "$APP/ipmonitor.conf" "$BACKUP/ipmonitor.conf"
exit 0
