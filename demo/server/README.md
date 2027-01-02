# SAWM Defense 1.6.2 · Monitor one Linux user service

For process, network, CPU, GPU and kernel visibility across a Linux host, use [the host monitor](../host/README.md). This separate profile monitors a service you own. Start with a staging unit and local monitoring. For the disposable lab, use the [Docker quick start](../README.md). For wider host telemetry and the Linux SOC client, see the [native CLI](../../docs/CLI.md).

The host companion reads a single systemd user unit and checks two operator-approved SHA-256 digests, the active state, main process, and CPU and memory accounting when available. It can check one loopback health endpoint. Docker receives categorical observations through a private Unix socket. It has no host PID namespace, systemd bus, Docker socket or privileged capabilities.

The local guard can start the selected service once if the operator delegates it. The model may also observe or escalate for review. The guard checks the current evidence and the human grant independently. It never stops a running process, changes firewall rules, executes a model-supplied command or runs as root.

## 1. Enrol a service you trust

Requirements include a Linux host with Python 3.10+, a working `/usr/bin/systemctl --user`, Docker Engine with Compose v2 and the same non-root numeric UID on both sides of the socket. Docker Desktop on macOS and Windows and UID-remapped deployments do not provide this socket arrangement. Use a dedicated, unprivileged user. Keep credentials and the monitor directory inaccessible to untrusted workloads. The companion relies on local account security. A process acting as the operator could change grants or reports.

Use an ordinary long-running `.service` with a main PID, no aliases, templates or drop-ins, and a regular application executable or configuration file under 256 MiB. Keep the two files owned by you or root without group or public write permission. Symlinks are refused. Review unit dependencies and startup hooks, which systemd can invoke when starting the unit. File verification covers only the enrolled unit and one selected artifact. It does not cover every dependency, loaded byte, environment file or kernel component.

Run the commands from this directory. In **both terminals**, set these local values. Use a separate directory per unit and operator.

```sh
umask 077
export SAWM_MONITOR_DIR="$HOME/.sawm-service/example"
export SAWM_SERVICE_UID="$(id -u)" SAWM_SERVICE_GID="$(id -g)"
mkdir -p "$SAWM_MONITOR_DIR/run" "$SAWM_MONITOR_DIR/reports"
chmod 700 "$SAWM_MONITOR_DIR" "$SAWM_MONITOR_DIR/run" "$SAWM_MONITOR_DIR/reports"
```

In terminal 1, check the exact unit, expected executable or configuration, and checksums against a trusted deployment record. Hashing a potentially modified file by itself cannot establish trust. Replace the example paths and both digest placeholders.

```sh
systemctl --user show --property=Id,FragmentPath,DropInPaths,NeedDaemonReload example.service
python3 -I -B service_guard.py --directory "$SAWM_MONITOR_DIR" \
  --unit example.service --unit-sha256 '<approved unit SHA-256>' \
  --artifact /srv/example/config.json --artifact-sha256 '<approved artifact SHA-256>'
```

By default there is no HTTP request. To check a known endpoint that you control, add `--health-port 8080`. It performs a GET to `http://127.0.0.1:8080/health` and expects status 200 without redirects. Use only a read-only health endpoint. This check is an availability signal and cannot establish the identity of the responder. The CPU threshold defaults to 90 percent of one core, the memory threshold to 512 MiB. Override with `--cpu-percent` and `--memory-mib`. An unknown measurement can reflect unavailable systemd accounting.

## 2. Verify locally, then choose the model

In terminal 2, request one local snapshot. No account or model is involved. Stop if the integrity value is not `approved`. Resolve changed or unavailable evidence with an independent trusted deployment record.

```sh
docker compose -f compose.server.yaml run --rm watch python -Bu service_watch.py --check
docker compose -f compose.server.yaml run --rm watch
```

Choose one of these modes.

- `local` monitors without Cloud, model calls or service actions. It writes status and a local review draft when operator attention is needed.
- `code` uses SAWM and a fresh [Basira authorization code](https://basira.sawm.io/defense-lab?lang=en) entered at a hidden prompt. Free limits apply across the account. A fresh code can invalidate another session. Near expiry or exhaustion, monitoring stays local. Restart with a new code when eligible. Free memory recall is restricted to this authorization session.
- `key` uses a dedicated Basira space, entity and metered service key. Use a principal restricted to that entity with read and write access and `events:write`, `memory:recall`, `tsst:recall` and, for SAWM, `sawm:run`. Enter the key only at the masked prompt. In this mode a local receipt allows verified recall after a restart for the same service, space and entity. Use separate credentials for each service.

Confirm the model name shown before entering any secret. Choose `private` to skip optional counting or `yes` to allow it. Standard API logs and charges or trial limits still apply. The model receives categorical observations, timestamps, authority and verified previous evidence. Basira stores the structured incident and measured outcome. No unit name, host address, path, PID, file contents or original file digest is included in these facts. Never put secrets into unit names or share the private control folder.

### Optional personal model

This server profile supports a personal model with a Basira service key. The selected provider receives incident facts and a minimized history. It can charge its own fees independently of Basira. There is no automatic switch to another provider. Store the provider secret alone in a private file outside this repository, readable by your UID with mode 0400. See [provider compatibility](../PERSONAL-MODEL.md). Use the exact provider model ID and one of `openai`, `mistral` or `deepseek`.

```sh
export SAWM_MODEL_PROVIDER=openai
export SAWM_MODEL_NAME='<model ID>'
export SAWM_MODEL_KEY_PATH="$HOME/.config/sawm/my-model-key"
docker compose -f compose.server.yaml -f compose.model.yaml run --rm watch
```

Choose `key`. To return to SAWM, stop this process and use only `compose.server.yaml` again.

## 3. Delegate one recovery and retain the veto

By default the guard observes only. For a service that **must be running** and can safely be started, relaunch the companion with `--allow-start` added to its original command. Place a single-use grant in the private control folder. The profile leaves this grant outside the container mounts.

```sh
touch "$SAWM_MONITOR_DIR/START-ONCE"
```

This authorizes a single start attempt for a stopped or failed unit, including an intentional stop. The model must recommend it. The guard checks that the original grant still exists, the observation is fresh, the unit is still absent, the digests are approved and no hold is active. It consumes the grant before issuing a bounded `systemctl --user start`. It checks the resulting state twice. A timeout or missing verification requires human review. Review stale grants after any interruption. Never authorize a unit unless you would start it manually under the same conditions.

Before maintenance, or to veto a pending action, set a hold and withdraw the grant. A hold cannot cancel a start already handed to systemd.

```sh
touch "$SAWM_MONITOR_DIR/HOLD"
rm -f "$SAWM_MONITOR_DIR/START-ONCE"
```

After review, remove only `HOLD` to resume monitoring. Create another grant separately for another authorized start.

## 4. Review the evidence

Read the private `reports` directory. The monitor polls every 15 seconds by default. Persistent anomalies trigger review after a second reading. The model chooses the action. Local limits govern sampling, operator grants and spend. There are at most three review attempts per hour by default with a five-minute minimum interval in a running monitor. A review can generate several API calls. The local limit is separate from billing and account quotas.

- `status.json` shows current health, mandate, mode and available Free allowance.
- `incident-*.json` records each attempted review, including the recommendation, cited prior case when available, local outcome, measurements and storage confirmation.
- `operator-review.eml` contains the latest unsent draft when the guard becomes unavailable, an issue persists for at least 90 seconds, or a review needs attention. Inspect timestamps and the live status before forwarding it. No email or report is automatically submitted.
- `anchor.json` and `budget.json` are local working records. Keep them private. A missing or unverifiable saved reference can prevent further model decisions. Investigate service access and memory rights before retrying.

Use Ctrl+C in both terminals to stop. Withdraw outstanding grants. A service already started stays under systemd control. Reports and Cloud records remain until managed separately. Revoke dedicated service keys after use.

## Reproduce the host check

[Linux verification on GitHub Actions](https://github.com/SAWM-io/sawm-defense/actions/workflows/service-lab.yml) runs the pinned image against a disposable user service on an Ubuntu runner. It checks the local socket, the operator hold, one authorised start, loopback HTTP health and refusal to start after a file changes. These checks supply a fixed request to exercise the guard. They do not use a model, a customer server, an API credential or a Basira account. The test script is for a disposable hosted runner only.
