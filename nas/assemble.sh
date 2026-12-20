#!/bin/sh
# Baut den Paketordner nas/build/ipmonitor zusammen (Programmdateien aus dem Hauptordner dazukopieren)
set -e
cd "$(dirname "$0")"
rm -rf build
mkdir -p build
cp -r ipmonitor build/ipmonitor
mkdir -p build/ipmonitor/app
cp ../monitor_core.py ../geraet_auslesen.py ../funk.py build/ipmonitor/app/
cp ipmonitor-nas-einrichten.sh build/ipmonitor/einrichten.sh
echo "Paketordner: $(pwd)/build/ipmonitor"
