#!/bin/bash

# Simple hydra-like brute-force simulation using curl
# Usage: ./hydra_bruteforce.sh PORT USERNAME ATTEMPTS
# Example: ./hydra_bruteforce.sh 5010 admin 6

PORT=${1}
USER=${2:-admin}
ATTEMPTS=${3:-6}

if [ -z "$PORT" ]; then
  echo "Usage: $0 PORT [USERNAME] [ATTEMPTS]"
  exit 1
fi

OUTDIR="$(dirname "$0")/output"
mkdir -p "$OUTDIR"
LOGFILE="$OUTDIR/hydra_${PORT}.log"

echo "[*] Starting brute-force simulation against http://localhost:${PORT}/login -> ${ATTEMPTS} attempts" | tee -a "$LOGFILE"

for i in $(seq 1 $ATTEMPTS); do
  PASS="bad${i}"
  echo "[+] Attempt #${i}: user=${USER} pass=${PASS}" | tee -a "$LOGFILE"
  curl -s -X POST "http://localhost:${PORT}/login" \
    -d "username=${USER}&password=${PASS}" \
    -A "hydra/9.0" >> "$LOGFILE" 2>&1
  echo "" >> "$LOGFILE"
  sleep 1
done

echo "[*] Brute-force simulation complete. Output: $LOGFILE"
