#!/bin/sh
# Disposable OpenWrt guest only: a missing firewall executable must not remove
# administrative HTTP access. Always put the package-owned symlink/file back.
set -eu

command -v jsonfilter >/dev/null
set -- $(pidof magitrickled)
test "$#" -eq 1
old_pid=$1
original=$(command -v iptables-save)
backup=/tmp/mtci-iptables-save
test -n "$original"
test ! -e "$backup"
test ! -L "$backup"
restore() {
  if [ -e "$backup" ] || [ -L "$backup" ]; then
    mv "$backup" "$original"
  fi
  /etc/init.d/magitrickle restart
}
trap restore EXIT HUP INT TERM
mv "$original" "$backup"
! command -v iptables-save
/etc/init.d/magitrickle restart

ready=0
for attempt in $(seq 1 60); do
  if curl --silent --fail --max-time 3 http://127.0.0.1:8080/api/v1/system/settings >/tmp/mtci-recovery-settings.json &&
     curl --silent --fail --max-time 3 http://127.0.0.1:8080/api/v1/system/update >/tmp/mtci-recovery-update.json; then
    set -- $(pidof magitrickled)
    state=$(jsonfilter -i /tmp/mtci-recovery-settings.json -e '@.operation.state' 2>/dev/null || true)
    error=$(jsonfilter -i /tmp/mtci-recovery-settings.json -e '@.operation.error' 2>/dev/null || true)
    status=$(curl --silent --max-time 3 --output /tmp/mtci-recovery-status \
      --write-out '%{http_code}' --header 'Content-Type: application/json' \
      --data '{"action":"status"}' http://127.0.0.1:8080/api/v1/system/hooks/netfilterd)
    if [ "$#" -eq 1 ] && [ "$1" != "$old_pid" ] && [ ! -e /proc/"$old_pid"/exe ] &&
       [ "$state" = failed ] && [ "$status" != 204 ] &&
       printf '%s' "$error" | grep -Fq 'prepare routing tables' &&
       printf '%s' "$error" | grep -Fq 'not found'; then
      ready=1
      break
    fi
  fi
  sleep 1
done
test "$ready" -eq 1
grep -Eq '"can_install"[[:space:]]*:[[:space:]]*true' /tmp/mtci-recovery-update.json
curl --silent --show-error --fail --max-time 5 http://127.0.0.1:8080/ >/tmp/mtci-recovery-index.html
test -s /tmp/mtci-recovery-index.html
set -- $(pidof magitrickled)
test "$#" -eq 1
printf '%s\n' 'PASS: real missing iptables-save keeps settings, WebUI and updater available; routing is not ready'

recovery_pid=$1
restore
trap - EXIT HUP INT TERM
normal=0
for attempt in $(seq 1 60); do
  if curl --silent --fail --max-time 3 http://127.0.0.1:8080/api/v1/groups >/tmp/mtci-recovered-groups.json &&
     curl --silent --fail --max-time 3 http://127.0.0.1:8080/api/v1/system/settings >/tmp/mtci-recovered-settings.json; then
    set -- $(pidof magitrickled)
    state=$(jsonfilter -i /tmp/mtci-recovered-settings.json -e '@.operation.state' 2>/dev/null || true)
    status=$(curl --silent --max-time 3 --output /tmp/mtci-recovered-status \
      --write-out '%{http_code}' --header 'Content-Type: application/json' \
      --data '{"action":"status"}' http://127.0.0.1:8080/api/v1/system/hooks/netfilterd)
    if [ "$#" -eq 1 ] && [ "$1" != "$recovery_pid" ] && [ ! -e /proc/"$recovery_pid"/exe ] &&
       { [ -z "$state" ] || [ "$state" = succeeded ]; } && [ "$status" = 204 ]; then
      normal=1
      break
    fi
  fi
  sleep 1
done
test "$normal" -eq 1
printf '%s\n' 'PASS: restored iptables-save returns the same installed build to healthy routing'
