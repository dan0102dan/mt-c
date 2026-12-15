#!/bin/sh
# Phase 7 end-to-end fault-injection + soak test (migration-plan.md's
# "end-to-end: full daemon ... stub upstream + stub subscription server
# ... fault injection ... Exit: e2e suite green; 24h host soak flat").
#
# Run inside a disposable VM. The daemon performs real network setup.
# MT_BENCH_PREBUILT=1 uses the supplied daemon and .build/bench tools.
# Exercise a changing subscription along with redirects, a non-2xx reply,
# an oversized body and a refused connection during DNS load and SIGHUPs.
# The 4s interval makes these subscriptions due at each minute tick.
# The bounded worker queue may defer some of the five simultaneous jobs.
#
# Subscriptions are enabled for fetching, with empty interfaces so their
# runtime rulesets stay disabled. The DNS group is disabled too. This is
# a bounded fault test (D-36). Record the actual duration and fetch counts.
set -u
REPO="$(cd "$(dirname "$0")/../.." && pwd)"
BIN="$REPO/.build/bench"
BACKEND_C_DIR="$REPO/src/backend-c"
DAEMON="${DAEMON:-$BACKEND_C_DIR/build/host/magitrickled-c}"
OUT_DIR="${1:-$REPO/docs/c-rewrite/soak-c-subscriptions}"
DURATION="${DURATION:-90}"
SAMPLE_INTERVAL="${SAMPLE_INTERVAL:-5}"
DNS_PORT=3557
UPSTREAM_PORT=5397
STUB_SUB_PORT=18300
HTTP_PORT=18301
CFG=$(mktemp /tmp/mt-c-subscription-fault-soak.XXXXXX) || exit 1
trap 'rm -f "$CFG"' EXIT

mkdir -p "$OUT_DIR"
RSS_CSV="$OUT_DIR/rss.csv"
echo "sec,rss_kb" > "$RSS_CSV"

cat > "$CFG" <<EOF
configVersion: 0.7.0
app:
  httpWeb:
    enabled: true
    auth:
      enabled: false
    host:
      address: "127.0.0.1"
      port: $HTTP_PORT
    skin: default
  dnsProxy:
    host:
      address: "127.0.0.1"
      port: $DNS_PORT
    upstream:
      address: 127.0.0.1
      port: $UPSTREAM_PORT
    disableRemap53: true
    maxIdleConns: 10
    maxConcurrent: 100
    timeout: 5s
  netfilter:
    iptables:
      chainPrefix: MT_
    ipset:
      tablePrefix: mt_
      additionalTTL: 5m0s
    disableIPv4: false
    disableIPv6: false
    startMarkTableIndex: 1298229100
  link: []
  showAllInterfaces: true
  logLevel: info
groups:
  - id: aaaaaaaa
    name: soak-group
    color: "#ffffff"
    interface: eth0
    enable: false
    rules:
      - id: bbbbbbbb
        name: r1
        type: namespace
        rule: fault-soak.example.com
        enable: true
subscriptions:
  # enable:true + interface:"" (matches Go's subscriptionAsRuntimeRuleSet
  # / this port's mt_sub_runtime_group exactly: enable is forced false
  # whenever the interface is empty) -- this makes each subscription
  # eligible for auto-update (mt_sub_is_due only checks Enable/URL/
  # Interval, not Iface) while its *synthesized ruleset* stays disabled,
  # so no real netfilter ipset-to-link work is attempted. Only the
  # fetch/refresh/rebuild-array code under test actually runs.
  - id: 10000001
    name: good-alternating
    interface: ""
    enable: true
    url: "http://127.0.0.1:$STUB_SUB_PORT/good"
    interval: 4
  - id: 10000002
    name: redirect-loop
    interface: ""
    enable: true
    url: "http://127.0.0.1:$STUB_SUB_PORT/loopA"
    interval: 4
  - id: 10000003
    name: not-found
    interface: ""
    enable: true
    url: "http://127.0.0.1:$STUB_SUB_PORT/404"
    interval: 4
  - id: 10000004
    name: oversized
    interface: ""
    enable: true
    url: "http://127.0.0.1:$STUB_SUB_PORT/big"
    interval: 4
  - id: 10000005
    name: connection-refused
    interface: ""
    enable: true
    url: "http://127.0.0.1:1/nope"
    interval: 4
EOF

if [ "${MT_BENCH_PREBUILT:-0}" != 1 ]; then
    echo "== building bench tools + daemon"
    ( cd "$REPO/tools/bench" && go build -o "$BIN/dnsstub" ./dnsstub && go build -o "$BIN/dnsload" ./dnsload ) || exit 1
    ( cd "$BACKEND_C_DIR" && make build/host/magitrickled-c >/dev/null ) || exit 1
fi

"$BIN/dnsstub" -listen "127.0.0.1:$UPSTREAM_PORT" -cname 2 >"$OUT_DIR/dnsstub.log" 2>&1 &
STUB_DNS=$!
python3 "$REPO/tools/bench/subscription_fault_stub.py" "$STUB_SUB_PORT" >"$OUT_DIR/stub_sub.log" 2>&1 &
STUB_SUB=$!

# Wait for the stub subscription server to actually accept connections
# before starting the daemon -- its auto-update timer's very first tick
# fires almost immediately (mt_loop_add_timer's initial_ms=0), so a
# fixed short sleep here is a real race that would otherwise show up as
# spurious i/o-error fetch failures on cycle 0 only.
j=0
while [ "$j" -lt 50 ]; do
    if curl -s -o /dev/null "http://127.0.0.1:$STUB_SUB_PORT/404"; then break; fi
    j=$((j + 1))
    sleep 0.1
done
if [ "$j" -eq 50 ] || ! kill -0 "$STUB_DNS" || ! kill -0 "$STUB_SUB"; then
    echo "bench stubs failed to start" >&2
    kill "$STUB_DNS" "$STUB_SUB" 2>/dev/null
    exit 1
fi

"$DAEMON" --config "$CFG" >"$OUT_DIR/daemon.log" 2>&1 &
DP=$!
sleep 1

if ! kill -0 "$DP" 2>/dev/null; then
    echo "daemon failed to start:"; cat "$OUT_DIR/daemon.log"
    kill -9 "$STUB_DNS" "$STUB_SUB" 2>/dev/null
    exit 1
fi

"$BIN/dnsload" -server "127.0.0.1:$DNS_PORT" -proto udp -concurrency 10 \
    -duration "${DURATION}s" -ndomains 5000 \
    -pattern 'q%06d.fault-soak.example.com.' >"$OUT_DIR/load_udp.json" 2>&1 &
LOAD=$!

i=0
hup_count=0
while [ "$i" -lt "$DURATION" ]; do
    rss=$(awk '/VmRSS/{print $2}' "/proc/$DP/status" 2>/dev/null || echo 0)
    echo "$i,$rss" >> "$RSS_CSV"
    if ! kill -0 "$DP" 2>/dev/null; then
        echo "daemon died mid-soak at t=${i}s"
        cat "$OUT_DIR/daemon.log"
        kill -9 "$STUB_DNS" "$STUB_SUB" "$LOAD" 2>/dev/null
        exit 1
    fi
    # Reload under load a few times through the run (not on the very
    # first or last sample) -- exercises SIGHUP concurrently with
    # in-flight DNS traffic and due subscription fetches.
    if [ "$i" -gt 0 ] && [ $((i % 20)) -eq 0 ]; then
        kill -HUP "$DP" 2>/dev/null
        hup_count=$((hup_count + 1))
    fi
    sleep "$SAMPLE_INTERVAL"
    i=$((i + SAMPLE_INTERVAL))
done

load_ok=no
if wait "$LOAD" && python3 -c '
import json, sys
row = json.load(sys.stdin)
sys.exit(0 if row["sent"] == row["ok"] > 0 and not row["errors"] else 1)
' < "$OUT_DIR/load_udp.json"; then load_ok=yes; fi
final_rss=$(awk '/VmRSS/{print $2}' "/proc/$DP/status" 2>/dev/null || echo 0)
final_hwm=$(awk '/VmHWM/{print $2}' "/proc/$DP/status" 2>/dev/null || echo 0)
echo "$DURATION,$final_rss" >> "$RSS_CSV"

alive="no"
kill -0 "$DP" 2>/dev/null && alive="yes"

sync_errors=$(grep -cE "failed to (fetch|sync) subscription:" "$OUT_DIR/daemon.log")
scheduled_errors=$(grep -c "failed to schedule subscription sync:" "$OUT_DIR/daemon.log")
good_fetches=$(grep -c "^served /good" "$OUT_DIR/stub_sub.log")
reloads=$(grep -c "config reloaded" "$OUT_DIR/daemon.log")

kill -TERM "$DP" 2>/dev/null
sleep 1
terminated_cleanly="no"
if ! kill -0 "$DP" 2>/dev/null; then
    # LeakSanitizer may exit non-zero after the daemon logged a clean stop.
    if wait "$DP"; then terminated_cleanly="yes"; fi
else
    kill -9 "$DP" 2>/dev/null
fi
kill -9 "$STUB_DNS" "$STUB_SUB" 2>/dev/null

{
    echo "duration_sec: $DURATION"
    echo "daemon_alive_at_end_of_soak: $alive"
    echo "daemon_terminated_cleanly_on_sigterm: $terminated_cleanly"
    echo "final_rss_kb: $final_rss"
    echo "peak_rss_kb (VmHWM): $final_hwm"
    echo "sighup_reloads_sent: $hup_count"
    echo "sighup_reloads_logged: $reloads"
    echo "changing_subscription_responses: $good_fetches"
    echo "subscription_fetch_failures_logged: $sync_errors"
    echo "subscription_scheduling_failures_logged: $scheduled_errors"
    echo "dns_load_validated: $load_ok"
    echo "dns_load: $(cat "$OUT_DIR/load_udp.json" 2>/dev/null)"
} > "$OUT_DIR/summary.txt"

cat "$OUT_DIR/summary.txt"
echo "raw daemon log: $OUT_DIR/daemon.log" >&2
echo "raw rss samples: $RSS_CSV" >&2

if [ "$alive" != yes ] || [ "$terminated_cleanly" != yes ] || [ "$load_ok" != yes ] ||
   [ "$good_fetches" -lt 1 ] || [ "$sync_errors" -lt 1 ] || [ "$reloads" -ne "$hup_count" ]; then
    exit 1
fi
exit 0
