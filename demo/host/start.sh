#!/bin/sh
# Foreground operator session only. Does not install a daemon or start any monitored service.
set -eu
umask 077
cd "$(dirname "$0")"
if [ "$(uname -s)" != Linux ] || [ "$(id -u)" = 0 ]; then
    echo "Use a non-root session directly on the Linux host." >&2
    exit 1
fi
case "${1-}" in
    ""|--flashbacks|--check) ;;
    *) echo "Use sh start.sh [--flashbacks|--check]" >&2; exit 1 ;;
esac
test "$#" -le 1
export SAWM_HOST_DIR="${SAWM_HOST_DIR:-$HOME/.sawm-host}"
export SAWM_HOST_UID="$(id -u)" SAWM_HOST_GID="$(id -g)"
export COMPOSE_DISABLE_ENV_FILE=1
case "$SAWM_HOST_DIR" in /*) ;; *) echo "Use an absolute directory." >&2; exit 1 ;; esac
docker compose -f compose.host.yaml config --quiet
docker compose -f compose.host.yaml pull
python3 -IB host_agent.py --directory "$SAWM_HOST_DIR" &
collector=$!
cleanup() {
    kill "$collector" 2>/dev/null || true
    wait "$collector" 2>/dev/null || true
}
trap cleanup EXIT
trap 'exit 1' HUP INT TERM
i=0
while [ "$i" -lt 30 ]; do
    sleep 1
    kill -0 "$collector" 2>/dev/null || exit 1
    if [ -f "$SAWM_HOST_DIR/signals/summary.json" ]; then break; fi
    i=$((i + 1))
done
test -f "$SAWM_HOST_DIR/signals/summary.json"
echo "Private local dashboard in $SAWM_HOST_DIR/dashboard.html"
echo "Private review history in $SAWM_HOST_DIR/reports/memory.html after a live review."
if [ "${1-}" = --check ]; then
    docker compose -f compose.host.yaml run --rm -T watch python -Bu host_watch.py --check
else
    docker compose -f compose.host.yaml run --rm watch python -Bu host_watch.py "$@"
fi
