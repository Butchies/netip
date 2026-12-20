#!/bin/sh
# App entfernen (Daten werden mitgeloescht)
LOG=/tmp/debug_apkg
[ -f $LOG ] && echo "APKG_DEBUG: $0 $@" >> $LOG
path=$1
[ -x "$path/stop.sh" ] && "$path/stop.sh" "$path"
rm -rf "$path"
rm -rf "${IPM_WEBROOT:-/var/www}/ipmonitor"
exit 0
