#!/bin/sh
# $1 = Installationsordner der App; legt die kleine Webseite fuer die NAS-Oberflaeche an
LOG=/tmp/debug_apkg
[ -f $LOG ] && echo "APKG_DEBUG: $0 $@" >> $LOG
path=$1
WEBDIR="${IPM_WEBROOT:-/var/www}/ipmonitor"
mkdir -p "$WEBDIR"
ln -sf "$path"/web/* "$WEBDIR"/
exit 0
