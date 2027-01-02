"""One fixed command per connection. Only the local console uses this channel."""
import json
import socket
from pathlib import Path

CHANNEL = Path("/run/lab/guard.sock")
LEDGER_START_SECONDS = 12


def call(command):
    with socket.socket(socket.AF_UNIX) as conn:
        # Keep the ordinary control timeout. Only restart and reset can start a worker.
        restarting = command == "recover" or (
            isinstance(command, dict) and command.get("op") == "apply"
            and command.get("decision", {}).get("action") == "restart")
        conn.settimeout(4 + LEDGER_START_SECONDS if restarting else 4)
        conn.connect(str(CHANNEL))
        conn.sendall(json.dumps(command).encode("ascii") + b"\n")
        with conn.makefile("rb") as stream:
            return json.loads(stream.readline(1024 * 512))


if __name__ == "__main__":
    assert call("state")["watching"]
