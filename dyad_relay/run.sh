#!/usr/bin/env sh
set -eu

OPTIONS="/data/options.json"
export DATA_DIR="/data"
export PORT="$(jq -r '.port // 8787' "$OPTIONS" 2>/dev/null || echo 8787)"
export PUBLIC_BASE_URL="$(jq -r '.public_base_url // ""' "$OPTIONS" 2>/dev/null || echo "")"
export MAX_FILE_MB="$(jq -r '.max_file_mb // 100' "$OPTIONS" 2>/dev/null || echo 100)"
export RETENTION_DAYS="$(jq -r '.retention_days // 30' "$OPTIONS" 2>/dev/null || echo 30)"
export TLS_CERT="$(jq -r '.tls_cert // ""' "$OPTIONS" 2>/dev/null || echo "")"
export TLS_KEY="$(jq -r '.tls_key // ""' "$OPTIONS" 2>/dev/null || echo "")"
export INGRESS_PORT="8099"

echo "Starting Dyad Relay on port ${PORT} (INGRESS_PORT=${INGRESS_PORT}, DATA_DIR=${DATA_DIR}, RETENTION_DAYS=${RETENTION_DAYS})"
exec node /app/server.js
