#!/usr/bin/env bash
# For a disposable GitHub-hosted Ubuntu runner. No account, model or API calls.
set -euo pipefail
umask 077
[[ "${RUNNER_ENVIRONMENT:-}" == github-hosted && "${RUNNER_OS:-}" == Linux ]]
[[ $(id -u) != 0 && -d "$XDG_RUNTIME_DIR" ]]
tmp=$(mktemp -d)
unit="sawm-check-$(basename "$tmp").service"
units="$XDG_RUNTIME_DIR/systemd/user"
mkdir -p "$units"
file="$units/$unit"
[[ ! -e "$file" ]]
guard=
cleanup() {
  if [[ -n "$guard" ]]; then
    kill "$guard" || true
    wait "$guard" || true
  fi
  systemctl --user stop "$unit" || true
  rm -f -- "$file"
  systemctl --user daemon-reload
  rm -rf -- "$tmp"
}
trap cleanup EXIT
export SAWM_MONITOR_DIR="$tmp" SAWM_SERVICE_UID="$(id -u)" SAWM_SERVICE_GID="$(id -g)"
mkdir "$tmp/run" "$tmp/reports"
cat > "$tmp/worker.py" <<'PY'
from http.server import BaseHTTPRequestHandler, HTTPServer
class Health(BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200 if self.path == "/health" else 404)
        self.end_headers()
HTTPServer(("127.0.0.1", 17891), Health).serve_forever()
PY
cat > "$file" <<UNIT
[Unit]
Description=Disposable SAWM Defense health check
[Service]
Type=exec
ExecStart=/usr/bin/python3 -IB $tmp/worker.py
NoNewPrivileges=yes
UNIT
systemctl --user daemon-reload
systemctl --user show --all --property=Id,LoadState,NeedDaemonReload,ActiveState,DropInPaths "$unit"
python3 -IB service_guard.py --directory "$tmp" --allow-start --unit "$unit" \
  --unit-sha256 "$(sha256sum "$file" | cut -d' ' -f1)" --artifact "$tmp/worker.py" \
  --artifact-sha256 "$(sha256sum "$tmp/worker.py" | cut -d' ' -f1)" --health-port 17891 &
guard=$!
for _ in {1..50}; do [[ -S "$tmp/run/agent.sock" ]] && break || sleep 0.1; done
[[ -S "$tmp/run/agent.sock" ]]
run_watch() {
  docker compose -f compose.server.yaml run -T --rm watch python -B "$@"
}
run_watch service_watch.py --check
touch "$tmp/START-ONCE" "$tmp/HOLD"
run_watch - <<'PY'
from service_watch import contact
m = contact("measure")
assert m["facts"]["mandate"] == "hold" and m["facts"]["integrity"] == "approved", m["facts"]
assert contact("restart", m["ticket"])["result"] == "vetoed"
print("Hold respected.")
PY
[[ -f "$tmp/START-ONCE" ]]
rm "$tmp/HOLD"
run_watch - <<'PY'
from service_watch import contact
m = contact("measure")
assert m["facts"]["state"] == "inactive" and m["facts"]["http"] == "failed", m["facts"]
reply = contact("restart", m["ticket"])
print(reply)
assert reply["result"] == "start-confirmed" and reply["facts"]["http"] == "healthy"
assert contact("peek")["facts"]["mandate"] == "review"
PY
[[ ! -e "$tmp/START-ONCE" ]]
systemctl --user is-active "$unit"
curl -fsS --noproxy '*' --max-time 3 http://127.0.0.1:17891/health
systemctl --user stop "$unit"
printf '\n# Change after enrolment\n' >> "$tmp/worker.py"
touch "$tmp/START-ONCE"
run_watch - <<'PY'
from service_watch import contact
m = contact("measure")
assert m["facts"]["integrity"] == "changed", m["facts"]
assert contact("restart", m["ticket"])["result"] == "vetoed"
assert contact("peek")["facts"]["process"] == "absent"
print("File change detected. Start refused.")
PY
[[ -f "$tmp/START-ONCE" ]]
