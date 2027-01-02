"""Optional, local choice of model. Memory credentials never enter this adapter.

The operator selects one fixed HTTPS destination and mounts a separate provider
credential. No proxy lookup, redirects, provider retries, tools or SAWM fallback.
"""
import http.client
import json
import os
import re
import secrets
import stat
import time

_SECRET = "/run/secrets/llm_api_key"
_PROVIDERS = {
    "openai": ("api.openai.com", "/v1/chat/completions", "max_completion_tokens"),
    "mistral": ("api.mistral.ai", "/v1/chat/completions", "max_tokens"),
    "deepseek": ("api.deepseek.com", "/chat/completions", "max_tokens"),
}
_MODEL = {
    "openai": r"(?:gpt-[a-z0-9]|o[1-9])[a-z0-9._-]{0,60}",
    "mistral": r"(?:open-)?(?:mistral|ministral|magistral|devstral|codestral|pixtral|voxtral)-[a-z0-9][a-z0-9._-]{0,60}",
    "deepseek": r"deepseek-[a-z0-9][a-z0-9._-]{0,60}",
}
_SECRET_PATTERN = re.compile(
    r"bsr_(?:live|test)_|dlv1_|\b(?:[A-Z2-7]{4}-){4}[A-Z2-7]{4}\b|"
    r"\b(?:mem|ent|ev|prn)_[\w-]{12,}|\bbearer\s+|private key|\bsk-[a-z0-9_-]{12,}", re.I)
_TIMEOUT = 75


def _credential():
    fd = os.open(_SECRET, os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        info = os.fstat(fd)
        if not stat.S_ISREG(info.st_mode) or info.st_mode & 0o022 or not 16 <= info.st_size <= 514:
            raise ValueError
        raw = os.read(fd, 515)
    finally:
        os.close(fd)
    if not re.fullmatch(rb"[A-Za-z0-9._~-]{16,512}(?:\r?\n)?", raw):
        raise ValueError
    key = raw.rstrip(b"\r\n").decode("ascii")
    if key.lower().startswith(("bsr_", "dlv1_", "mem_", "ent_")):
        raise ValueError
    return key


def model_status():
    """Only these public labels are safe to display. Incomplete opt-in fails closed."""
    provider = os.environ.get("SAWM_MODEL_PROVIDER")
    model = os.environ.get("SAWM_MODEL_NAME")
    if provider is None and model is None:
        try:
            os.lstat(_SECRET)
        except FileNotFoundError:
            return "sawm"
        except OSError:
            pass
        return "invalid"
    if provider not in _PROVIDERS or not re.fullmatch(_MODEL[provider], model or ""):
        return "invalid"
    try:
        if _SECRET_PATTERN.search(model) or _credential() in model:
            return "invalid"
    except (OSError, ValueError):
        return "invalid"
    return provider


def _unique(items):
    result = dict(items)
    if len(result) != len(items):
        raise ValueError
    return result


def _parse(text):
    return json.loads(text, object_pairs_hook=_unique)


def prepare(prompt):
    """Replace original memory and case IDs with fresh, turn-scoped references."""
    prefix, marker, data = prompt.partition('{"human_mandate":')
    if not prefix or not marker or len(prompt) > 14000:
        raise ValueError
    payload = _parse(marker + data)
    if set(payload) != {"human_mandate", "delegated_actions", "current_evidence", "verified_Basira_history"}:
        raise ValueError
    history = payload["verified_Basira_history"]
    if (type(payload["human_mandate"]) is not str or type(payload["delegated_actions"]) is not list
            or type(payload["current_evidence"]) is not dict or type(history) is not list or len(history) > 2):
        raise ValueError
    aliases = {}
    public = []
    for row in history:
        key, text = row["id"], row["text"]
        number = row.get("number", len(public) + 1)
        if (not re.fullmatch(r"[0-9a-f]{32}", key) or key in aliases.values()
                or type(text) is not str or not 1 <= len(text) <= 1100
                or type(number) is not int or not 1 <= number <= 10000):
            raise ValueError
        alias = secrets.token_hex(16)
        if alias in aliases:
            raise ValueError
        aliases[alias] = key
        public.append(dict(id=alias, number=number, text=text))
    payload["verified_Basira_history"] = public
    data = json.dumps(payload, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if _SECRET_PATTERN.search(prefix + data):
        raise ValueError
    return prefix, data, payload["current_evidence"], aliases


def complete(provider, prefix, data, aliases, read, parse):
    """One bounded JSON request. Never return the raw response or credential."""
    host, path, limit = _PROVIDERS[provider]
    key = _credential()
    body = {"model": os.environ["SAWM_MODEL_NAME"], limit: 520, "stream": False,
            "messages": [{"role": "system", "content": prefix}, {"role": "user", "content": data}],
            "response_format": {"type": "json_object"}}
    if provider == "openai":
        body["store"] = False
    if provider == "deepseek":
        body["thinking"] = {"type": "disabled"}
    raw = json.dumps(body, ensure_ascii=False, allow_nan=False).encode("utf-8")
    if len(raw) > 32768 or key.encode("ascii") in raw:
        raise ValueError
    headers = {"Content-Type": "application/json", "Accept": "application/json",
               "Authorization": "Bearer " + key}
    deadline = time.monotonic() + _TIMEOUT
    conn = http.client.HTTPSConnection(host, timeout=_TIMEOUT)
    try:
        conn.request("POST", path, body=raw, headers=headers)
        with conn.getresponse() as response:
            if response.status != 200 or response.headers.get_content_type() != "application/json":
                raise ValueError
            result = _parse(read(response, conn, deadline))
    finally:
        conn.close()
    choices = result["choices"]
    if type(choices) is not list or len(choices) != 1 or choices[0]["finish_reason"] != "stop":
        raise ValueError
    message = choices[0]["message"]
    if (message.get("role") != "assistant" or message.get("refusal") or message.get("tool_calls")
            or message.get("function_call") or result.get("error")):
        raise ValueError
    text = message["content"]
    if type(text) is not str or not 1 <= len(text) <= 4096:
        raise ValueError
    decision = parse(text, [{"id": a} for a in aliases])
    if any(key in field or _SECRET_PATTERN.search(field) for field in decision.values()):
        raise ValueError
    if decision["reference"]:
        decision["reference"] = aliases[decision["reference"]]
    usage = result.get("usage") or {}
    completion = usage.get("completion_tokens", 0)
    if type(completion) is not int or not 0 <= completion <= 520:
        raise ValueError
    tokens = usage.get("total_tokens")
    return decision, tokens if type(tokens) is int and 0 <= tokens <= 1000000 else None
