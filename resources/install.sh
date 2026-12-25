#!/bin/bash
# Installs / updates the Propusk service. Run as root by the app:  install.sh <resources dir> <user name>
set -u
RES="$1"
USER_NAME="$2"
APP="/Library/Application Support/Propusk"
PLIST="/Library/LaunchDaemons/local.propusk.plist"
LOG="/Library/Logs/Propusk.log"
LABEL="local.propusk"
ENGINE="propusk-engine"

[ "$(id -u)" -eq 0 ] || { echo "need root"; exit 1; }
[ -x "$RES/$ENGINE" ] || { echo "engine not found in $RES"; exit 1; }
USER_UID=$(id -u "$USER_NAME") || exit 1
USER_HOME=$(dscl . -read "/Users/$USER_NAME" NFSHomeDirectory 2>/dev/null | awk '{print $2}')

# stop whatever ran before: an older Propusk, or the same tool under its old name (Obhod)
launchctl bootout "system/$LABEL" 2>/dev/null
pfctl -a com.apple/propusk -F all 2>/dev/null      # capture rules of a previous version, if it died uncleanly
for old in local.obhod; do
  launchctl bootout "system/$old" 2>/dev/null
  launchctl bootout "gui/$USER_UID/$old" 2>/dev/null
  rm -f "/Library/LaunchDaemons/$old.plist"
  [ -n "$USER_HOME" ] && rm -f "$USER_HOME/Library/LaunchAgents/$old.plist"
done
sleep 0.5

mkdir -p "$APP"
# carry over the user's site list and on/off state from the old name
OLD="/Library/Application Support/obhod"
if [ -d "$OLD" ] && [ "$OLD" != "$APP" ]; then
  [ -f "$APP/hostlist.txt" ] || { [ -f "$OLD/hostlist.txt" ] && grep -q '^\[' "$OLD/hostlist.txt" && cp -p "$OLD/hostlist.txt" "$APP/hostlist.txt"; }
  [ -f "$APP/state.json" ] || { [ -f "$OLD/state.json" ] && cp -p "$OLD/state.json" "$APP/state.json"; }
  rm -rf "$OLD"
fi

cp -f "$RES/$ENGINE" "$APP/$ENGINE"
chown root:wheel "$APP" "$APP/$ENGINE"
chmod 755 "$APP" "$APP/$ENGINE"
xattr -dr com.apple.quarantine "$APP" 2>/dev/null

# keep the user's site list if it is already in the sectioned format, else install the default one
if [ -f "$APP/hostlist.txt" ] && grep -q '^\[' "$APP/hostlist.txt"; then
  :
else
  [ -f "$APP/hostlist.txt" ] && mv -f "$APP/hostlist.txt" "$APP/hostlist.old.txt"
  cp -f "$RES/hostlist.txt" "$APP/hostlist.txt"
fi
# Programs that ignore the system proxy are captured by name and have a group of their own in the default
# list. Add it to an existing list once, and only on a Mac that has the program. The text is taken from the
# default list: from the program's comment line to the next empty line.
add_program_group() {   # <section> <application> <first words of its comment>
  [ -d "$2" ] || return 0
  grep -q "^\[$1\]" "$APP/hostlist.txt" && return 0
  awk -v m="$3" 'index($0, m) == 1 {f=1} f && /^[[:space:]]*$/ {exit} f' "$RES/hostlist.txt" > "$APP/.group.tmp"
  if [ -s "$APP/.group.tmp" ]; then printf '\n' >> "$APP/hostlist.txt"; cat "$APP/.group.tmp" >> "$APP/hostlist.txt"; fi
  rm -f "$APP/.group.tmp"
}
add_program_group linken  "/Applications/Linken Sphere 2.app" "# Linken Sphere:"
add_program_group dolphin "/Applications/Dolphin Anty.app"    "# Dolphin Anty:"
# new in 1.5: on every start TG WS Proxy (a Telegram proxy) makes one request that makes the provider choke
# the whole bypass for five minutes. A helper group keeps that request on the Mac. Added once, and only
# where that program is present (the menu app adds it too if the program is installed later).
if { [ -d "/Applications/TG WS Proxy.app" ] || { [ -n "$USER_HOME" ] && { [ -d "$USER_HOME/Applications/TG WS Proxy.app" ] || [ -d "$USER_HOME/Library/Application Support/TgWsProxy" ]; }; }; } \
   && ! grep -q '^\[tgwsproxy\]' "$APP/hostlist.txt"; then
  cat >> "$APP/hostlist.txt" <<'EOT'

# TG WS Proxy (прокси для Telegram) при каждом запуске один раз пробует запасной канал через Cloudflare.
# Провайдер в ответ на такой запрос на 5 минут глушит весь обход. Пропуск не выпускает этот запрос
# наружу, а TG WS Proxy через 3 секунды сам переходит на обычный канал, как и раньше.
# Адреса берутся из списка самого TG WS Proxy и обновляются сами.
[tgwsproxy] hold capture feed=tgwsproxy
EOT
fi
chown "$USER_NAME" "$APP/hostlist.txt"
chmod 600 "$APP/hostlist.txt"   # may hold upstream proxy passwords (via=)

cat > "$PLIST" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$APP/$ENGINE</string>
    <string>--port</string><string>1080</string>
    <string>--hostlist</string><string>$APP/hostlist.txt</string>
    <string>--state</string><string>$APP/state.json</string>
    <string>--manage-proxy</string>
    <string>--capture-port</string><string>1081</string>
    <string>--logfile</string><string>$LOG</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>$LOG.stderr</string>
</dict>
</plist>
EOF
chown root:wheel "$PLIST"
chmod 644 "$PLIST"
launchctl bootstrap system "$PLIST" || { echo "launchctl bootstrap failed"; exit 1; }

for _ in $(seq 1 40); do
  curl -s -m 1 --noproxy '*' http://127.0.0.1:1080/status >/dev/null 2>&1 && { echo "ok"; exit 0; }
  sleep 0.25
done
echo "service did not start, see $LOG"
exit 1
