#!/bin/sh
LOG=/tmp/debug_apkg
[ -f $LOG ] && echo "APKG_DEBUG: $0 $@" >> $LOG
# Python 3 noetig (auf dem My Cloud OS5 vorhanden, sonst ueber Entware: opkg install python3)
for p in python3 /usr/bin/python3 /opt/bin/python3; do
    command -v $p >/dev/null 2>&1 && exit 0
done
echo "IP Monitor: Python 3 nicht gefunden" >> $LOG
exit 1
