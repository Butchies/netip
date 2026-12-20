#!/bin/sh
# Schaltet IP Monitor AUS
APPDIR=$1
[ -z "$APPDIR" ] && APPDIR=$(cd "$(dirname "$0")" && pwd)
LOG=/tmp/debug_apkg
[ -f $LOG ] && echo "APKG_DEBUG: $0 $@" >> $LOG
PIDF="$APPDIR/data/ipmonitor.pid"
[ -f "$PIDF" ] || exit 0
PID=$(cat "$PIDF")
if kill -0 "$PID" 2>/dev/null; then
    kill "$PID" 2>/dev/null                  # SIGTERM: speichert den Verlauf und beendet sich
    i=0
    while kill -0 "$PID" 2>/dev/null && [ $i -lt 10 ]; do sleep 1; i=$((i+1)); done
    kill -0 "$PID" 2>/dev/null && kill -9 "$PID" 2>/dev/null
fi
rm -f "$PIDF"
exit 0
