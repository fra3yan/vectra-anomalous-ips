#!/bin/bash
# Ambil IP dari Vectra, isolasi yang ada di kedua daftar, lalu buka isolasi yang sudah tidak anomali.
# Log eksekusi ada di folder logs: dd-mm-yyyy_anomalous_ips.log, dd-mm-yyyy_isolate.log, dd-mm-yyyy_unisolate.log
set -euo pipefail

DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
PY="${PYTHON:-python3.10}"
DAY="$(date +%d-%m-%Y)"
LOG_DIR="${LOG_DIR:-$DIR/logs}"
ANOMALOUS_LOG="$LOG_DIR/${DAY}_anomalous_ips.log"
ISOLATE_LOG="$LOG_DIR/${DAY}_isolate.log"
UNISOLATE_LOG="$LOG_DIR/${DAY}_unisolate.log"
LOCK="${LOCK:-/tmp/vectra-xdr.lock}"

mkdir -p "$LOG_DIR"

exec 9>"$LOCK"
if ! flock -n 9; then
  stamp="$(date -Is)"
  echo "$stamp skipped, previous run still active" >>"$ANOMALOUS_LOG"
  echo "$stamp skipped, previous run still active" >>"$ISOLATE_LOG"
  echo "$stamp skipped, previous run still active" >>"$UNISOLATE_LOG"
  exit 0
fi

echo "===== $(date -Is) =====" >>"$ANOMALOUS_LOG"
"$PY" "$DIR/fetch_anomalous_ips.py" >>"$ANOMALOUS_LOG" 2>&1

echo "===== $(date -Is) =====" >>"$ISOLATE_LOG"
"$PY" "$DIR/isolate_xdr_endpoints.py" >>"$ISOLATE_LOG" 2>&1

echo "===== $(date -Is) =====" >>"$UNISOLATE_LOG"
"$PY" "$DIR/unisolate_xdr_endpoints.py" >>"$UNISOLATE_LOG" 2>&1
