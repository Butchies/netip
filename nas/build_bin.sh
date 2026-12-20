#!/bin/sh
# Laeuft in einem Debian-Container (siehe Workflow): baut die WD-OS5-App (.bin) mit mksapkg-OS5 der WD-Community.
set -e
apt-get update -qq
apt-get install -y -qq libxml2 openssl git ca-certificates >/dev/null
git clone --depth 1 https://github.com/JediNite/wdpksrc /tmp/wdpksrc
cp -r /work/nas/build/ipmonitor /tmp/wdpksrc/wdpk/ipmonitor
cd /tmp/wdpksrc/wdpk/ipmonitor
chmod +x /tmp/wdpksrc/mksapkg-OS5
mkdir -p /work/bin
for fullmodel in MyCloudEX2Ultra-EX2Ultra WDMyCloudEX2100-EX2100 WDMyCloudDL2100-DL2100 WDMyCloudEX4100-EX4100 WDMyCloudDL4100-DL4100 MyCloudPR2100-PR2100 MyCloudPR4100-PR4100 WDMyCloudMirror-MirrorG2; do
    model=${fullmodel%-*}; name=${fullmodel#*-}
    /tmp/wdpksrc/mksapkg-OS5 -E -s -m "$model" > /dev/null
    mv ../${model}*.bin* "/work/bin/ipmonitor_2.0_${name}.bin"
done
ls -l /work/bin
