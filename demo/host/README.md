# SAWM Defense 1.6.1 · Linux host monitoring

Use this profile on a Linux server you administer. The collector reads the host directly under your normal account. The Docker reviewer receives eight categories. It can ask for human review or continue observing. An alert does not grant permission to kill a process, change the firewall or alter the kernel. For delegated recovery of a named service, see the [separate service guard](../server/README.md).

[Inspect the delivery](../inspection/README.md) · [Run the disposable lab first](../README.md#english) · [See the Liquid Memory test](../FLASHBACK.md) · [Ubuntu verification](https://github.com/SAWM-io/sawm-defense/actions/workflows/host-lab.yml)

## Start on Linux

You need Python 3.10+, Linux procfs, a local Docker Engine with Compose v2 and the same non-root numeric UID inside and outside the container. Docker Desktop on a workstation cannot inspect a remote Linux host. Do not mount the Docker socket, host root or a remote server's procfs.

From a reviewed checkout, in this directory, choose a private location owned by you. Use a separate location per machine and operator. Keep it outside any repository, web root or synced folder. The default is `$HOME/.sawm-host`.

```sh
cd demo/host
sh start.sh --check
sh start.sh
```

The check prints a single category summary and exits without an account. The first CPU sample can be unknown. The second command runs in the foreground. Stop with Ctrl+C. Each start sets a new observation baseline. To include optional historical verification on live reviews, run `sh start.sh --flashbacks` instead of the second command. A prior verified case can require **three additional memory requests**.

| Choice | Behaviour |
|---|---|
| `local` | Measure and report locally without any model or Basira request. Docker still needs to download the image at installation. |
| `code` | Create or reopen [Security Researcher](https://basira.sawm.io/defense-lab?lang=en) and enter a five-minute code at the masked prompt. Reviews use the session quota. A new code replaces the session. Free history is scoped to the current session. |
| `key` | Use a separate project, entity and limited Basira service key. Follow the [metered setup](../README.md#english). Use one entity per host. A matching local receipt can restore the recall chain across restarts. Memory requests and decisions can incur fees. |

Choose `private` to skip voluntary counting, or `yes` for aggregate measurements. Neither sends a user report. Usage limits, API logs and memory writes apply to live reviews. If a Free session expires or runs out of decisions, the collector stays local. A live review sends only process turnover, changes in listening or bound ports, CPU and GPU load categories, kernel and module changes, taint and visibility. The model also sees a fixed mandate and a verified prior observation when available. API routing and authentication are separate.

## Review a change

Open `dashboard.html` in the private directory locally. On a headless server, inspect `inventory.json` and `timeline.json` in the terminal or copy the private report over an approved secure channel. Keep these files private. They contain process names, PIDs, addresses and ports. No web server is started.

- **Processes** include visible numeric PIDs, user IDs, short names, start ticks, resident memory and CPU deltas. One core at full load represents 100% for a process. Start ticks help distinguish PID reuse. No environment, arguments or process memory are collected.
- **Ports** include TCP listeners and local UDP endpoints in the collector's IPv4 and IPv6 network namespace. The change feed compares TCP listeners and unconnected UDP bindings. A disappeared listener does not prove that the firewall closed a port. No external port probing occurs.
- **Resources** include total CPU and available per-device utilisation and memory from DRM sysfs and NVIDIA's system tool. An absent reading is unknown. Unavailable device metrics remain visible in the gaps list.
- **Kernel** includes release, loaded module names, the taint value and readable hardening settings, including ASLR, lockdown and LSM information. A change or taint can have legitimate causes. No kernel module is installed. This collector cannot establish kernel integrity against an attacker with root or kernel privileges.

By default, the collector samples every 15 seconds. Port, module and control changes, a tainted kernel, new visibility gaps, 25 process starts or exits per sample, or CPU or GPU use at 90% can trigger a review. The load threshold applies to total CPU, an individual process or a GPU. These thresholds select observations for review. The model chooses the recommendation. Very short activity can be missed. Other network namespaces, hidden processes and restricted security files may be invisible. Limits include 65,536 processes, 65,536 socket entries, 8,192 modules and 256 GPUs. Review the reported gaps.

The reader checks freshness, picks the newest eligible alert and limits automated reviews to one every five minutes and three per rolling hour by default. Local observations continue while inference runs. It can skip events during an inference, a hold or a rate limit. Combined events can be reviewed together. Persistent conditions can trigger further reviews. Missing or stale input stops the reader. Restart it after restarting the collector.

```sh
# In another terminal, with the same private directory
export SAWM_HOST_DIR="${SAWM_HOST_DIR:-$HOME/.sawm-host}"
touch "$SAWM_HOST_DIR/signals/HOLD"
```

This blocks new live reviews while the file exists. It cannot retract a request already sent. To resume, remove only your own HOLD file and wait for a fresh observation. The host collector continues to measure.

## Evidence and retention

- `inventory.json` contains the latest full visible inventory. The dashboard limits long tables. `timeline.json` keeps up to 32 recent change samples with counts and up to 16 entries per change category. Both restart with the collector.
- `signals/summary.json` contains categorical evidence, timestamps, local random scope and session values, sample numbers and control flags. This read-only folder is the only collector input to Docker. The reviewer writes in `reports/`. It has no mount of the inventory, the Docker socket or the host PID namespace.
- `reports/status.json` shows the latest reader state. `reports/memory.html` links up to 20 local receipts after a review. A verified recall is distinct from a citation. Historical proof is marked only when Basira returns two historical projections and the later evidence passes the receipt check.
- `reports/host-incident-*.json` files persist until you archive or remove them. `operator-review.eml` is the latest unsent draft. Inspect timestamps. Set your own retention and disk budget. Keep the budget, cursor and receipt files private. Changes by the local operator can affect the monitor. Deleting local files does not remove remote records.

## Manual sampling and personal model

For separate terminals, export the following values in both. Choose this workflow instead of the foreground launcher.

```sh
export SAWM_HOST_DIR="$HOME/.sawm-host"
export SAWM_HOST_UID="$(id -u)" SAWM_HOST_GID="$(id -g)"
```

In terminal one, run `python3 -IB host_agent.py --directory "$SAWM_HOST_DIR" --interval 15`. In terminal two, request one review or start continuous monitoring.

```sh
docker compose -f compose.host.yaml run --rm watch python -Bu host_watch.py --once --flashbacks
```

The explicit `--once` request reviews the current sample even without a new alert. It uses the hourly allowance. For continuous monitoring omit `--once`. A private code is session-based, so keep the same session running to demonstrate recall in Free mode.

[Configure your provider and a private key file](../PERSONAL-MODEL.md). For this host profile use a file readable only by the operator with mode 0400. Use the same non-root UID in Docker. Select `key` or `code` in the prompt. Your provider may charge for each request.

```sh
docker compose -f compose.host.yaml -f compose.model.yaml run --rm watch python -Bu host_watch.py --flashbacks
```

[Linux procfs](https://docs.kernel.org/filesystems/proc.html) · [Kernel taint flags](https://docs.kernel.org/admin-guide/tainted-kernels.html) · [Network namespaces](https://man7.org/linux/man-pages/man7/network_namespaces.7.html) · [NVIDIA telemetry](https://docs.nvidia.com/deploy/nvidia-smi/index.html)
