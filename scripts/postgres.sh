#!/usr/bin/env sh
set -eu

NAME="${NAME:-enigma-postgres}"
IMAGE="${IMAGE:-postgres:16-alpine}"
PORT="${PORT:-5432}"
USER="${POSTGRES_USER:-postgres}"
DB="${POSTGRES_DB:-enigma}"
PASSWORD="${POSTGRES_PASSWORD:-postgres}"

case "${1:-}" in
  up)
    if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
      if docker ps --format '{{.Names}}' | grep -qx "$NAME"; then
        echo "Container $NAME already running."
      else
        docker start "$NAME"
      fi
    else
      docker run -d --name "$NAME" -p "$PORT:5432" \
        -e POSTGRES_USER="$USER" \
        -e POSTGRES_DB="$DB" \
        -e POSTGRES_PASSWORD="$PASSWORD" \
        "$IMAGE"
    fi
    ;;
  down)
    if docker ps -a --format '{{.Names}}' | grep -qx "$NAME"; then
      docker rm -f "$NAME"
    else
      echo "Container $NAME does not exist."
    fi
    ;;
  *)
    echo "Usage: $0 {up|down}"
    exit 1
    ;;
esac
