#!/bin/bash
# obhod — управление обходом DPI на macOS.
#   sudo ./obhod.sh install   полный режим: системный демон под root (фейк-пакеты,
#                             YouTube + Discord/X/rutracker/Meta...) и системный PAC
#   ./obhod.sh install        режим без root: агент пользователя (только YouTube)
#   ./obhod.sh uninstall      убрать всё (для демона — через sudo)
#   ./obhod.sh on | off       включить / выключить PAC (прокси остаётся запущенным)
#   ./obhod.sh restart        перезапустить прокси (после правки obhod.py; демон — через sudo)
#   ./obhod.sh status         состояние
#   ./obhod.sh test           проверить сайты через прокси
#   ./obhod.sh log            хвост лога
set -u

SRC="$(cd "$(dirname "$0")" && pwd)"
LABEL="local.obhod"
PORT=1080
PAC="http://127.0.0.1:$PORT/proxy.pac"
PY=/usr/bin/python3

# --- два режима: демон (root) и агент (пользователь) ---
D_APP="/Library/Application Support/obhod"
D_PLIST="/Library/LaunchDaemons/$LABEL.plist"
D_LOG="/Library/Logs/obhod.log"
REAL_USER="${SUDO_USER:-$(id -un)}"
REAL_HOME=$(eval echo "~$REAL_USER")
REAL_UID=$(id -u "$REAL_USER")
A_APP="$REAL_HOME/Library/Application Support/obhod"
A_PLIST="$REAL_HOME/Library/LaunchAgents/$LABEL.plist"
A_LOG="$REAL_HOME/Library/Logs/obhod.log"

is_root() { [ "$(id -u)" -eq 0 ]; }
daemon_installed() { [ -f "$D_PLIST" ]; }
agent_installed() { [ -f "$A_PLIST" ]; }

current_log() { if daemon_installed; then echo "$D_LOG"; else echo "$A_LOG"; fi; }
current_app() { if daemon_installed; then echo "$D_APP"; else echo "$A_APP"; fi; }

need_root() {
  if ! is_root; then echo "Нужен root: sudo $0 $*"; exit 1; fi
}

# сетевые службы с реальным интерфейсом (Wi-Fi, Ethernet, iPhone USB), без VPN-профилей
services() {
  networksetup -listnetworkserviceorder | awk '
    /^\([0-9]+\) /  { sub(/^\([0-9]+\) /, ""); name=$0; next }
    /Device: [a-z]/ { if (name !~ /^\*/) print name }'
}

pac_on() {
  services | while IFS= read -r s; do
    networksetup -setautoproxyurl "$s" "$PAC" && echo "  PAC включён: $s"
  done
}

pac_off() {
  services | while IFS= read -r s; do
    if networksetup -getautoproxyurl "$s" | grep -q "127.0.0.1:$PORT/proxy.pac"; then
      networksetup -setautoproxystate "$s" off && echo "  PAC выключен: $s"
    fi
  done
}

wait_up() {
  for _ in $(seq 1 40); do
    curl -s -m 1 --noproxy '*' "http://127.0.0.1:$PORT/status" >/dev/null 2>&1 && return 0
    sleep 0.3
  done
  return 1
}

do_test() {
  local ok=0 total=0 code r
  for u in https://www.youtube.com/ https://rr1---sn-4g5e6nzz.googlevideo.com/generate_204 \
           https://youtubei.googleapis.com/ https://discord.com/ https://x.com/ \
           https://rutracker.org/forum/index.php https://www.instagram.com/ https://www.facebook.com/; do
    total=$((total + 1))
    code=$(curl -s -o /dev/null -m 12 -w '%{http_code}' -x "http://127.0.0.1:$PORT" "$u")
    if [ "$code" != "000" ]; then ok=$((ok + 1)); r="OK ($code)"; else r="не открылось"; fi
    printf '  %-58s %s\n' "$u" "$r"
  done
  echo "  итог: $ok из $total"
}

write_plist() {  # $1 plist, $2 app dir, $3 log
  cat > "$1" <<EOF
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>$LABEL</string>
  <key>ProgramArguments</key>
  <array>
    <string>$PY</string>
    <string>$2/obhod.py</string>
    <string>--port</string><string>$PORT</string>
    <string>--hostlist</string><string>$2/hostlist.txt</string>
    <string>--logfile</string><string>$3</string>
  </array>
  <key>RunAtLoad</key><true/>
  <key>KeepAlive</key><true/>
  <key>ProcessType</key><string>Interactive</string>
  <key>StandardErrorPath</key><string>$3.stderr</string>
</dict>
</plist>
EOF
}

copy_files() {  # $1 app dir
  mkdir -p "$1"
  cp "$SRC/obhod.py" "$1/obhod.py"
  if [ -f "$1/hostlist.txt" ] && ! cmp -s "$SRC/hostlist.txt" "$1/hostlist.txt"; then
    cp "$1/hostlist.txt" "$1/hostlist.txt.bak"
    echo "  прежний список доменов сохранён в $1/hostlist.txt.bak"
  fi
  cp "$SRC/hostlist.txt" "$1/hostlist.txt"
}

remove_agent() {
  if agent_installed; then
    launchctl bootout "gui/$REAL_UID/$LABEL" 2>/dev/null
    rm -f "$A_PLIST"
    rm -rf "$A_APP"
    echo "  агент пользователя удалён"
  fi
}

remove_daemon() {
  if daemon_installed; then
    launchctl bootout "system/$LABEL" 2>/dev/null
    rm -f "$D_PLIST"
    rm -rf "$D_APP"
    echo "  системный демон удалён"
  fi
}

case "${1:-status}" in
  install)
    if is_root; then
      echo "Ставлю obhod в полном режиме (системный демон под root)..."
      remove_agent
      launchctl bootout "system/$LABEL" 2>/dev/null
      copy_files "$D_APP"
      chown -R root:wheel "$D_APP"; chmod 755 "$D_APP"; chmod 644 "$D_APP/obhod.py"
      # список доменов можно править без sudo; код — только root
      chown "$REAL_USER" "$D_APP/hostlist.txt"
      write_plist "$D_PLIST" "$D_APP" "$D_LOG"
      chown root:wheel "$D_PLIST"; chmod 644 "$D_PLIST"
      launchctl bootstrap system "$D_PLIST" || { echo "launchctl не смог запустить демон"; exit 1; }
      LIST="$D_APP/hostlist.txt"; LOGF="$D_LOG"
    else
      echo "Ставлю obhod без root (только YouTube; для остального: sudo $0 install)..."
      if daemon_installed; then echo "Уже стоит системный демон. Сначала: sudo $0 uninstall"; exit 1; fi
      copy_files "$A_APP"
      mkdir -p "$(dirname "$A_PLIST")" "$(dirname "$A_LOG")"
      write_plist "$A_PLIST" "$A_APP" "$A_LOG"
      launchctl bootout "gui/$REAL_UID/$LABEL" 2>/dev/null
      launchctl bootstrap "gui/$REAL_UID" "$A_PLIST" || { echo "launchctl не смог запустить агент"; exit 1; }
      LIST="$A_APP/hostlist.txt"; LOGF="$A_LOG"
    fi
    if ! wait_up; then echo "Прокси не поднялся, смотри $LOGF и $LOGF.stderr"; exit 1; fi
    echo "  прокси работает на 127.0.0.1:$PORT"
    pac_on
    echo "Проверка:"
    do_test
    echo "Готово. Перезапусти браузер, чтобы он подхватил PAC."
    echo "Список доменов: $LIST"
    ;;
  uninstall)
    if daemon_installed; then need_root uninstall; fi
    pac_off
    remove_daemon
    remove_agent
    echo "obhod удалён"
    ;;
  on)  pac_on ;;
  off) pac_off ;;
  restart)
    if daemon_installed; then
      need_root restart
      copy_files "$D_APP"; chown root:wheel "$D_APP/obhod.py"; chown "$REAL_USER" "$D_APP/hostlist.txt"
      launchctl kickstart -k "system/$LABEL"
    else
      copy_files "$A_APP"
      launchctl kickstart -k "gui/$REAL_UID/$LABEL"
    fi
    wait_up && echo "перезапущен"
    ;;
  status)
    if daemon_installed; then echo "режим: системный демон (root)"
    elif agent_installed; then echo "режим: агент пользователя (без root)"
    else echo "не установлен (sudo $0 install)"; fi
    curl -s -m 2 --noproxy '*' "http://127.0.0.1:$PORT/status" | $PY -c '
import json,sys
try: s=json.load(sys.stdin)
except Exception: print("прокси: не отвечает"); sys.exit()
print("прокси: работает %ds, соединений %d (обход %d, ошибок %d), активных %d" % (s["uptime"], s["connections"], s["desync"], s["errors"], s["active"]))
print("стратегия:", s["strategy"], "| фейк-пакеты:", "да" if s["raw_socket"] else "нет (нужен root)")'
    services | while IFS= read -r s; do
      printf '  %-20s %s\n' "$s" "$(networksetup -getautoproxyurl "$s" | tr '\n' ' ')"
    done
    echo "список доменов: $(current_app)/hostlist.txt"
    ;;
  test) do_test ;;
  log) tail -n 50 -f "$(current_log)" ;;
  *) sed -n '2,12p' "$0"; exit 1 ;;
esac
