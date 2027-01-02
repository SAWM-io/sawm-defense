# Review the 1.6.2 image before starting a service

The [pinned image reference](image.txt) identifies a Linux image index for amd64 and arm64. The lab [Compose file](../compose.yaml) and the [optional user service profile](../server/compose.server.yaml) use that same digest. The image contains the connector and local controller. SAWM inference and Basira storage run behind the API. No project key is supplied in the image.

## Read the client before trusting it

[Full Docker build context](../source/) · [Release checks and limits](TESTS.md) · [Read-only comparison script](verify.py) · [GitHub Actions runs](https://github.com/SAWM-io/sawm-defense/actions/workflows/lab-inspection.yml)

The client here is the source shipped in `/app`. The private memory and inference services run remotely. This repository does not include their implementation.

| Question | Code to inspect |
|---|---|
| What starts, and who can connect? | [Dockerfile](../source/Dockerfile), [console and request checks](../source/app.py), [local session](../source/access.py) |
| What can change on the machine? | [Lab guard and allowed actions](../source/guard.py), [disposable ledger](../source/ledger.py), [Compose restrictions](../quick.yaml) |
| What reaches an external service? | [Basira client](../source/cloud.py), [decision and evidence](../source/agent.py), [optional measurements](../source/metrics.py), [report preview and send](../source/sharing.py) |
| Where does consent happen? | [Dashboard](../source/web/index.html), [browser logic](../source/web/app.js), [offline tests](../checks/) |

## Compare the files without running the image

From `demo/inspection` in a clean checkout, use Python 3.11+ to compare the published source against the release inventory. Read the script before using it. The first command works without Docker. The last two download the pinned image and inspect a stopped container with no network. The script streams the files without extracting them, rejects unexpected paths and removes only the container it created.

```sh
python3 -IB verify.py
docker pull "$(cat image.txt)"
python3 -IB verify.py --image
```

You can also build a separate local image from the reviewed checkout. Use `docker build --network=none -t defense-local:1.6.2 ../source`. The base image is pinned. Build metadata and timestamps may change a rebuilt digest. The file comparison covers the application and checks the configured user, command and exposed port. Review the base image separately.

### Manual alternative

Start in this folder with Docker available. These commands create an inert container and copy the application into a fresh private directory. They never start the container or invoke code from the image. Keep the directory for your inspection. Review and remove it when finished.

```sh
set -eu
umask 077
image=$(cat image.txt)
docker pull "$image"
docker image inspect --format 'user={{.Config.User}} command={{json .Config.Cmd}}' "$image"
audit=$(mktemp -d)
container=$(docker create --network none "$image")
docker cp "$container:/app/." "$audit/"
docker rm -v "$container"
cp app.sha256 "$audit/"
(cd "$audit" && shasum -a 256 -c app.sha256)
printf 'Inspect files in %s\n' "$audit"
```

On Linux you can use `sha256sum -c app.sha256`. Review the directory for unexpected files as well. A match establishes agreement with this list. It does not certify the image or rule out defects. Check the [Dockerfile](Dockerfile), the pinned base and the platform inventories generated with Syft 1.51.0 in CycloneDX JSON. The local build name in the inventory was `basira-defense-reviewed:1.6.2`.

- [Linux amd64 inventory](bom-amd64.json)
- [Linux arm64 inventory](bom-arm64.json)
- [SHA-256 of every application file](app.sha256)

## Permissions and network traffic

| Component | Boundary |
|---|---|
| Docker Desktop Run | A single container runs the console, guard and synthetic service as UID 10001, with Docker’s ordinary network and writable container layer. No host files, devices, Docker API or extra capabilities are needed. The session lives in memory. Docker logs contain the private local link. Restarting invalidates that link. Remove the stopped container to discard its local files. |
| Guard in Compose | Runs as 10001, read-only root, no Linux capabilities, no external network. Owns the synthetic service and the local command socket. |
| Console in Compose | Runs as 10001, read-only root, all capabilities dropped. It publishes only 127.0.0.1 port 8788 and talks to the guard over a read-only volume mount. It needs outbound HTTPS. Credentials for the session are held on temporary storage. |
| [Linux host profile](../host/README.md) | An unprivileged Python companion reads local process, socket, resource and kernel data. The reviewer mounts only the summary directory read-only and the private output directory for writing. The optional personal-model override adds a read-only key file. Raw inventory stays outside Docker. |
| Optional server profile | Separate Compose command. Monitors one explicitly named systemd user unit and one approved file. The host helper receives no shell instructions. The guard checks local permission again before a start. [Limits and deployment](../server/README.md). |
| Inference | SAWM receives structured evidence, the human mandate and the verified history. An explicitly configured [personal provider](../PERSONAL-MODEL.md) receives its own key and model input instead. The provider may bill you directly. |
| Memory | The Free relay at basira.sawm.io processes code exchange, structured evidence and results. A service key uses basira-api.sawm.io. The application stores incident summaries in the selected Basira space. Removing a lab does not remove its remote records. |
| Anonymous milestones | Off by default. Checking the first box sends version, launch mode and a fixed step to `basira.sawm.io/api/v1/basira/cloud/defense-lab/metrics`. No session key, account reference, report, URL, error text or machine identifiers in this payload. The receiving service sees the network connection. Hourly totals expire after 30 days. |
| Other optional measurement | The [one-command lab](../quick.yaml) defaults to private mode. The optional dashboard checkbox or interactive yes setting includes exchange, decisions and saves. The web checkbox independently counts visits and enrollment outcomes. Aggregate checkpoints store the hour, checkpoint name and total for 30 days. Repeat-use measurement uses pseudonymous account or service identifiers. Quota enforcement and normal API logs remain active. |
| Sharing | The ten-field preview stays local until you click Send to SAWM. The server monitor never submits reports automatically. |

None of these Compose profiles requests the Docker control socket, privileged mode or the host PID or network namespace. The lab and server profiles have different scopes. Start with a synthetic case, then use a service you control in a staging environment.

## Account handoff

The quick setup generates a random local link after the guard is ready. Opening it does not register anyone. Select **Start protecting** and review the trial and access on Basira. A new user must confirm that they saved the credentials. The local tab and the Basira tab check the sender window, exact origins and a fresh random state. Only the single-use grant returns to the local console. The console exchanges it for a temporary lab session. The password stays on Basira. The manual code path remains available if a browser blocks the handoff.

## Checks you can repeat

Start the [lab](../README.md#english) and inspect the local link printed in your terminal. Never paste that link into a report. For Docker Desktop, use the latest private link in Logs. Run includes the guard in the same process, without Compose’s separate network boundary. A [published port](https://docs.docker.com/engine/network/port-publishing/) can be reachable from other machines. Prefer the loopback-only Compose profile on shared networks. The quick profile disables console log storage. Keep the link private. If lost, open a second terminal and run `docker compose -p sawm-defense-quick -f 'https://github.com/SAWM-io/sawm-defense.git#da723e35547185974b40f6c1dc77d58e15419f24:demo/quick.yaml' exec -T console python -B access.py --link`. For manual setup, run `docker compose exec -T console python -B access.py --link` in the Compose folder. Review the [veto exercise](../BLUE-TEAM.md) and compare the agent’s proposal, the guard’s decision and the measured outcome separately.


## Review the host collector separately

Inspect the Python files and launcher in [demo/host](../host/README.md). Their [checksums](../host/files.sha256) cover the companion, launcher and Compose files, separately from the 31 application files in the image. From the host profile directory run `sha256sum -c files.sha256`. Test with `sh start.sh --check` to see only the approved categories. The [historical verification](../FLASHBACK.md) reads the selected assertion, then requests two past cutoffs. No model decision or report submission occurs from this button.
