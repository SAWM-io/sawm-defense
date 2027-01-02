# Docker lab 1.6.2 · Release checks

SAWM ran these checks on 2 January 2027. This is a first-party test record. It provides no independent certification or guarantee of security. [Check the source against the image yourself](README.md) or [review the GitHub job](https://github.com/SAWM-io/sawm-defense/actions/workflows/lab-inspection.yml).

```text
hajjar/basira-defense-agent@sha256:0096d98743015203410f4b1a6502f4f3b41a86f2696954a824cb3c8fffdf9989
```

| Check | Observation |
|---|---|
| Image review | A 31-file application inventory matched the build context and the files loaded from each Linux image. The extra build inputs are the Dockerfile and .dockerignore. We checked the base layer digests and scanned added layers and metadata for credential patterns and known test secrets. |
| Single container | Docker Desktop engine, Linux AMD64 and ARM64, default image command with a published loopback port. The console and sample ledger started without credentials. UID 10001, no mounts, no privileged mode. We exercised the engine path used by Run. |
| Restart and authorization | HTTP 403 with a missing or expired private link, mismatched origin or host, or a request to run a test before pairing. HTTP 200 with a fresh link. The port closed on stop. |
| Browser | Manual recovery on an assigned port at 320, 375 and 1366 pixels. No startup measurement before opt-in. The Compose browser handoff used simulated grants in English, French, Russian and Chinese. |
| Public registration | The unchanged ARM64 image reached the live registration page. No registration occurred before approval. A single approved signup returned HTTP 409 because the network had used its trial. We left the quota intact. The recovery controls were rechecked with a replay of that response. |
| First decision | An isolated signup with disposable account storage and a test transport created a 30-day trial with 200 memory credits. Automatic pairing started with 10 decisions. With a real Basira test account the live decision and memory endpoints each returned HTTP 200. SAWM selected restart for the synthetic outage, the guard restored the ledger, and the incident was saved. The remaining allowance was 9. No report was shared. This does not demonstrate a new public signup on an unused network. |
| Compose isolation | On both architectures the separate guard had only loopback, the console had no Docker socket and the offline ledger recovery passed. |
| Optional measurement | In an isolated receiver, both launch modes and eight steps were counted once per combination. All 16 corresponding requests without consent were rejected. No test counts were sent to the production store. |

## Repeat the local checks

Review the [ten public tests](../checks/) first. From `demo/source` with Python 3.11+ run `python3 -B -m unittest discover -s ../checks`. They use local fixtures. The live-API result above is a single observation. A new model decision can differ.

To reproduce the launch with a local-only port, start in `demo/inspection` after [checking the image](README.md).

```sh
docker run --rm -p 127.0.0.1:8788:8788 "$(cat image.txt)"
```

Open the newest link privately on this computer. Review **Scope & data**. Before approving a connection, check that both optional boxes are clear. For a live test, approve the trial, save the credentials once and review **Edit mandate**. Allow **Restart the ledger**, select **Unplanned outage** and run one test. Compare the decision, the guard result, service availability, save status and remaining allowance. Export your report before stopping. Keep credentials and local links out of GitHub.

## What the optional numbers mean

Each running console can send one event for each observed step. A reload turns the first checkbox off. The steps are `ready` (volunteer opted in on the private dashboard), `start` (opened or attempted to open Basira), `popup_blocked`, `connect_failed`, `connected`, `test_started`, `test_failed` and `test_completed` (the dashboard observed a decision, including a veto). A failed attempt can later succeed. Reports use a separate confirmation.

A pull, a process start or opening a port alone sends no milestone. Private sessions, early exits and offline requests may leave no evidence. Aggregate counts cannot establish how many unique people participated or whether a particular download came from a person or automation.
