# Connect a personal language model to Basira memory

The 1.6.2 Docker lab can send the decision request directly from the console to a provider you choose. Basira still stores results and verifies the evidence recalled for the next incident. The local guard checks every proposed action against your mandate and the current service state.

**Your provider may charge for each request, including requests made with a free Security Researcher session.** Check its pricing, data policy and budget controls before enabling this option. You can try the usual SAWM model by following the [standard lab instructions](README.md) with the base Compose file alone.

## What leaves the machine

| Recipient | Data |
|---|---|
| Your selected model provider | Its own key in the HTTPS authorization header, the instructions, your mandate, delegated actions, current evidence and up to two verified prior observations. Previous cases use temporary references. |
| Basira | Scoped requests for memory storage and retrieval. The free relay also checks synthetic facts, the proposed action and the remaining allowance. It receives no provider credential or model response text. |
| Local guard | The proposed action and rationale. The provider key is mounted only in the console. |

Keep secrets, personal details and real client data out of your mandate. Private mode disables optional usage counting. It leaves processing, provider charges, normal API logging and applicable quotas in effect.

Each decision allows one model request with a 520-token output limit. The client requests JSON over verified HTTPS. It follows no redirects and refuses incomplete responses, unknown references and unsupported actions. A provider failure stops the decision without retry or automatic switch to SAWM. A provider may bill a request even if the result is rejected.

## 1. Choose a provider and public model ID

Use a non-streaming chat model that supports JSON object responses and fits the token limit. Make sure your account has access to that model.

| `SAWM_MODEL_PROVIDER` | HTTPS host | Supported model name families |
|---|---|---|
| `openai` | [api.openai.com](https://developers.openai.com/api/reference/resources/chat/subresources/completions/methods/create) | `gpt-`, `o1`, `o3`, `o4` |
| `mistral` | [api.mistral.ai](https://docs.mistral.ai/capabilities/structured_output/json_mode) | Mistral, Ministral, Magistral, Devstral, Codestral, Pixtral and Voxtral |
| `deepseek` | [api.deepseek.com](https://api-docs.deepseek.com/api/create-chat-completion) | `deepseek-` with thinking disabled |

Provider and model names are visible in Docker metadata. Use only a public model ID here. The example uses Mistral. Change both names for another provider.

```sh
export SAWM_MODEL_PROVIDER=mistral
export SAWM_MODEL_NAME=mistral-large-latest
export SAWM_MODEL_KEY_PATH="$HOME/.sawm-defense-provider/llm_api_key"
```

## 2. Prepare a dedicated provider key

Use an interactive terminal on macOS or Linux with Python 3 and a local Docker engine. Keep the key outside the project. This command requests it without echo and creates a new file. It refuses to overwrite an existing one.

```sh
python3 - <<'PY'
import getpass, os, re, stat, warnings
from pathlib import Path
warnings.simplefilter("error", getpass.GetPassWarning)
os.umask(0o077)
p = Path(os.environ["SAWM_MODEL_KEY_PATH"])
p.parent.mkdir(mode=0o700, exist_ok=True)
d = p.parent.lstat()
if not stat.S_ISDIR(d.st_mode) or d.st_uid != os.getuid() or d.st_mode & 0o077:
    raise SystemExit("Use a private directory owned by your account.")
k = getpass.getpass("Provider API key (hidden): ")
if not re.fullmatch(r"[a-zA-Z0-9._~-]{16,512}", k) or k.lower().startswith(("bsr_", "dlv1_")):
    raise SystemExit("Enter a provider key.")
with p.open("x", encoding="ascii") as f:
    f.write(k + "\n")
    f.flush()
    os.fchmod(f.fileno(), 0o444)
PY
```

The enclosing directory must stay private with mode `0700`. The file inside is read-only with mode `0444` so the non-root console can read the individual mount. Keep the file in this directory. A Docker administrator or host administrator can access mounted credentials. Use a revocable key with a limited budget. Never paste the key into a Compose file, environment variable, dashboard or support request.

## 3. Start the Docker lab

Save [model.compose.yaml](model.compose.yaml) next to [compose.yaml](compose.yaml) from the same release. Export any existing reports before replacing the console. From that directory, run the following in the same terminal.

```sh
docker compose -f compose.yaml -f model.compose.yaml up --wait &&
docker compose -f compose.yaml -f model.compose.yaml exec console python -B access.py
```

Confirm the printed provider name. Choose `private` or `yes`. Press Enter for a free lab code, or supply your dedicated Basira demo space and service key for metered memory access. The service key needs memory access to its selected entity. The personal model never receives this key. Free sessions retain the lab allowance of 10 decisions over a rolling 24-hour window. Your model provider bills separately.

Open the private local link. Run **Unplanned outage** twice to inspect how historical evidence is used. A model can choose to cite an earlier incident or take a different action. Export your reports before stopping the lab.

```sh
docker compose -f compose.yaml -f model.compose.yaml down
```

The local key file remains available for reuse. To rotate it, stop the console, revoke the old key at the provider and create a fresh key file. Recreate the console after changing its configuration.

## Linux service monitoring

The overlay above configures only the Docker lab console. For the separate Linux service monitor, use a Basira service key when choosing a personal model. Supply the same two public model settings and mount the single provider key file read-only at `/run/secrets/llm_api_key` in the monitor client. Keep it out of the host guard. The monitor sends the selected service's status signals and earlier outcomes to the selected provider.


For the Linux host reviewer, use the [host profile and matching override](host/README.md). The host reviewer accepts a Free lab code or a service key. The separate systemd user service recovery profile requires a Basira service key to use a personal model.
