#!/usr/bin/env bash
# A systemd user timer that runs `./lab import-ci --if-new` every 30 minutes,
# so DefectDojo follows CI without anything reaching into this machine.
#   ./lab autoimport on       install and start the timer
#   ./lab autoimport off      stop and remove it
#   ./lab autoimport status   next run, and the last runs' output
# It runs while you are logged in (no lingering), like DefectDojo itself; a
# run while DefectDojo is down does nothing, and the next one catches up.
set -euo pipefail

LAB="$(cd "$(dirname "$0")/.." && pwd)"
UNIT=appsec-lab-import
DIR="${XDG_CONFIG_HOME:-$HOME/.config}/systemd/user"

case "${1:-status}" in
  on)
    mkdir -p "$DIR"
    cat > "$DIR/$UNIT.service" <<EOF
# Written by $LAB/lab autoimport on
[Unit]
Description=AppSec lab: import new CI reports into DefectDojo

[Service]
Type=oneshot
ExecStart="$LAB/lab" import-ci --if-new
Nice=10
NoNewPrivileges=yes
EOF
    cat > "$DIR/$UNIT.timer" <<EOF
# Written by $LAB/lab autoimport on
[Unit]
Description=AppSec lab: import new CI reports every 30 minutes

[Timer]
OnCalendar=*:07,37
RandomizedDelaySec=3min
Persistent=true

[Install]
WantedBy=timers.target
EOF
    systemctl --user daemon-reload
    systemctl --user enable --now "$UNIT.timer"
    echo "Timer on. ./lab autoimport status shows the next run and the last output."
    ;;
  off)
    systemctl --user disable --now "$UNIT.timer" 2>/dev/null || true
    rm -f "$DIR/$UNIT.service" "$DIR/$UNIT.timer"
    systemctl --user daemon-reload
    echo "Timer off and removed."
    ;;
  status)
    systemctl --user list-timers "$UNIT.timer" --all --no-pager
    echo
    journalctl --user -u "$UNIT.service" -n 30 --no-pager -o short-iso || true
    ;;
  *) echo "usage: ./lab autoimport on|off|status" >&2; exit 2 ;;
esac
