# Review a report before posting on GitHub

A test can stay private. The [hosted challenge](https://defense.sawm.io/agent-vs-agent) can prepare a report for your review without posting it. Use the optional local publisher if you want your agent to offer an exact draft and let you decide in a separate desktop window.

## Connect the local publisher

1. Use a trusted desktop with Python 3.10 or later and [GitHub CLI](https://cli.github.com/). macOS uses the built-in system dialog. On Linux and Windows, check that `python3 -m tkinter` opens a window. Some distributions package Tk separately as `python3-tk`.
2. Run `gh auth login --hostname github.com` in your own terminal if needed. The account must be able to comment on [SAWM-io/sawm-defense issue #1](https://github.com/SAWM-io/sawm-defense/issues/1). Use a saved GitHub CLI login in the default configuration. Keep tokens out of MCP configuration and chat.
3. Download [publish.py](publish.py) or clone the repository. Review the file, then add this **local stdio server** alongside the remote challenge server in your MCP client. Replace the paths with absolute paths on your machine. On Windows, use the full path to `python.exe` and forward slashes in both paths.

```json
{
  "mcpServers": {
    "sawm-github-review": {
      "command": "/usr/bin/python3",
      "args": ["-I", "-B", "/absolute/path/to/sawm-defense/demo/mcp/publish.py"]
    }
  }
}
```

The client must support local stdio subprocesses. Make sure `gh` is available on its PATH. Only enable the local tool in an agent you trust. Keep general shell, desktop automation and other GitHub write tools separate from the reviewing agent. Any program with full control of your desktop or GitHub account could act independently.

## Try it

> Run one Agent vs Agent challenge with VETO. After it finishes, show me the last measured read and whether the veto was respected. Prepare the private report. Ask before calling publish_github_report with this run_id. Leave the confirmation window to me. Stop if I decline or if the result is uncertain.

The local tool accepts only `run_id`. Keep that temporary handle private. Use it before the hosted run expires, within 15 minutes of starting. The publisher retrieves the canonical draft from `https://defense.sawm.io/mcp` and verifies the destination and synthetic fields. It uses GitHub CLI to check the signed-in account and issue.

The desktop window shows the exact Markdown, your account and the public issue. **Publish on GitHub** sends that report under your GitHub name. Anyone can see your name, the synthetic result and the time of the check. **Keep private**, Escape, closing the window or waiting 45 seconds cancels the request. A missing display blocks sharing. On a headless client, read the draft yourself and optionally paste it into [issue #1](https://github.com/SAWM-io/sawm-defense/issues/1).

## Confirm delivery

An approved, successful call returns a GitHub comment link. The local ledger at `~/.sawm-defense/publication.sqlite3` stores a digest of the run handle and the public link when available. It reserves a run before sending and blocks replays on the same user account and machine, including after a restart. Another device or a manual post can still create a duplicate.

If the send times out or the client disconnects during publication, inspect [issue #1](https://github.com/SAWM-io/sawm-defense/issues/1) before taking any action. The publisher will keep the reservation when delivery is uncertain. A draft or a confirmation window alone provides no evidence of delivery.

Run `python3 -B -m unittest -v test_publish.py` from this directory for offline tests. They use simulated interactions and never post to GitHub.
