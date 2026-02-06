#!/usr/bin/env sh
set -eu

NAME="${NAME:-enigma-postgres}"
IMAGE="${IMAGE:-postgres:16-alpine}"
PORT="${PORT:-5432}"
USER="${POSTGRES_USER:-postgres}"
DB="${POSTGRES_DB:-enigma}"
PASSWORD="${POSTGRES_PASSWORD:-postgres}"

if [ -n "${CONTAINER_CMD:-}" ]; then
  RUNTIME="$CONTAINER_CMD"
else
  if [ "$(uname -s)" = "Darwin" ] && command -v container >/dev/null 2>&1; then
    RUNTIME="container"
  else
    RUNTIME="docker"
  fi
fi

case "${1:-}" in
  up)
    if "$RUNTIME" ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
      if "$RUNTIME" ps --format '{{.Names}}' | grep -qx "$NAME"; then
        echo "Container $NAME already running."
      else
        "$RUNTIME" start "$NAME"
      fi
    else
      "$RUNTIME" run -d --name "$NAME" -p "$PORT:5432" \
        -e POSTGRES_USER="$USER" \
        -e POSTGRES_DB="$DB" \
        -e POSTGRES_PASSWORD="$PASSWORD" \
        "$IMAGE"
    fi
    ;;
  down)
    if "$RUNTIME" ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
      "$RUNTIME" rm -f "$NAME"
    else
      echo "Container $NAME does not exist."
    fi
    ;;
  *)
    echo "Usage: $0 {up|down}"
    exit 1
    ;;
esac
