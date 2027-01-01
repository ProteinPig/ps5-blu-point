#!/bin/sh
# Blu-Point 14.00 Native GPU (proteinpig fork) — persistent watcher.
#
# Runs the fork's 14.00 native-GPU chain (--native-gpu-growth) as a loop:
# after exploit.py exits, wait BLUPOINT_RESTART_DELAY seconds and run again.
# Jailbreak-only: after verifyOk (MOTO_POST_ELF set) it sends pldmgr to the
# elfldr socksrv (TCP 9021) and skips the HEN bootstrapper.  On-boot/tuning
# knobs are passed straight through as MOTO_* env.
#
# Requires network_mode: host + the PS5-facing NIC named by BLUPOINT_IFACE.
set -u

IFACE=${BLUPOINT_IFACE:-eth0}
TARGET_IP=${BLUPOINT_TARGET_IP:-10.77.0.2}
RA_INTERVAL=${BLUPOINT_RA_INTERVAL:-1}
ATTEMPTS=${BLUPOINT_ATTEMPTS:-500}
RESTART_DELAY=${BLUPOINT_RESTART_DELAY:-2}
LOOP=${BLUPOINT_LOOP:-1}
FOREVER=${BLUPOINT_FOREVER:-1}
EXTRA_ARGS=${BLUPOINT_EXTRA_ARGS:-}

log() { printf '%s [watcher] %s\n' "$(date '+%Y-%m-%d %H:%M:%S %Z')" "$*"; }

if [ ! -e "/sys/class/net/$IFACE" ]; then
  log "ERROR: network interface '$IFACE' not found."
  log "       The service needs network_mode: host and BLUPOINT_IFACE must name the PS5-facing host NIC."
  exit 1
fi

mkdir -p /tmp/opencode

log "starting: iface=$IFACE target-ip=$TARGET_IP ra-interval=$RA_INTERVAL attempts=$ATTEMPTS loop=$LOOP forever=$FOREVER"
log "MOTO_BOOT_DELAY=${MOTO_BOOT_DELAY:-14} MOTO_LEVELS=${MOTO_LEVELS:-2048} MOTO_NO_KSTUFF=${MOTO_NO_KSTUFF:-1}"
# Sanity: jailbreak-only sends MOTO_POST_ELF after verifyOk (if set).
if [ -n "${MOTO_POST_ELF:-}" ]; then
  log "MOTO_POST_ELF=$MOTO_POST_ELF (jailbreak-only, no HEN)"
  if [ ! -e "$MOTO_POST_ELF" ]; then
    log "WARNING: MOTO_POST_ELF not found: $MOTO_POST_ELF"
  fi
else
  log "MOTO_POST_ELF empty -> fork default (HEN via /artifacts)"
fi

child=""
stop() {
  if [ -n "$child" ]; then kill -TERM "$child" 2>/dev/null || true; fi
  exit 0
}
trap stop TERM INT

while :; do
  log "attempt start"
  # Fork README command for 14.00 full chain to HEN (on boot):
  #   MOTO_BOOT_DELAY=12 MOTO_LEVELS=2048,4096,8192 \
  #     python3 exploit.py --iface eth0 --target-ip 10.77.0.2 \
  #     --firmware 14.00 --native-gpu-growth --ra-interval 1
  set -- \
    --iface "$IFACE" \
    --firmware 14.00 \
    --target-ip "$TARGET_IP" \
    --native-gpu-growth \
    --ra-interval "$RA_INTERVAL" \
    --attempts "$ATTEMPTS"
  if [ "$FOREVER" = "1" ]; then
    set -- "$@" --forever
  fi
  # shellcheck disable=SC2086
  python3 -u /app/exploit.py "$@" $EXTRA_ARGS &
  child=$!
  wait "$child"
  rc=$?
  child=""

  log "attempt exited rc=$rc"
  if [ "$LOOP" != "1" ]; then
    exit "$rc"
  fi

  log "restarting in ${RESTART_DELAY}s"
  sleep "$RESTART_DELAY" &
  child=$!
  wait "$child"
  child=""
done
