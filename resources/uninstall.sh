#!/bin/bash
# Removes the Propusk service and turns the system PAC proxy off. Run as root by the app.
set -u
APP="/Library/Application Support/Propusk"
PLIST="/Library/LaunchDaemons/local.propusk.plist"
LABEL="local.propusk"
[ "$(id -u)" -eq 0 ] || { echo "need root"; exit 1; }

curl -s -m 5 --noproxy '*' -X POST -H 'X-Propusk: 1' http://127.0.0.1:1080/api/disable >/dev/null 2>&1
# fallback: switch off our PAC on every service directly
networksetup -listallnetworkservices | tail -n +2 | sed 's/^\*//' | while IFS= read -r s; do
  if networksetup -getautoproxyurl "$s" 2>/dev/null | grep -q '127.0.0.1:1080/proxy.pac'; then
    networksetup -setautoproxystate "$s" off
  fi
done
launchctl bootout "system/$LABEL" 2>/dev/null
pfctl -a com.apple/propusk -F all 2>/dev/null
pfctl -a com.apple/propusk -t propusk_cap -T kill 2>/dev/null
rm -f "$PLIST"
rm -rf "$APP"
echo ok
