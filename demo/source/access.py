"""Compose uses the console's tmpfs. Docker Desktop keeps the session in memory."""
import getpass
import json
import os
from pathlib import Path
import secrets
import sys
import tempfile
import warnings

import cloud

SECRET=Path("/tmp/console-access.json")
_desktop_session = None


def is_desktop():
    return _desktop_session is not None


def begin_desktop():
    """Only the main process can initialize this mode, before starting its threads."""
    global _desktop_session
    if is_desktop():
        raise FileExistsError("A Desktop session is already running.")
    ticket = secrets.token_urlsafe(32)
    _desktop_session = dict(setup=True, pairing=True, ticket=ticket, count_tests=False)
    return ticket


def read():
    if is_desktop():
        return _desktop_session.copy()
    try:
        return json.loads(SECRET.read_bytes())
    except (OSError,ValueError):
        return None


def disclose_model():
    provider = cloud.model_status()
    if provider == "invalid":
        sys.exit("Check the provider, public model name and mounted provider key. No model request was sent.")
    if provider == "sawm":
        print("SAWM receives your mandate, lab signals and verified earlier results.")
    else:
        print("Your selected provider is", provider)
        print("It receives your mandate, lab signals and verified earlier results for each decision.")
        print("Provider charges may apply even with a Free code. There is no automatic switch to SAWM.")
    print("Basira stores synthetic incident summaries.")


def choose_mode():
    print("Test with your own Basira account — Free")
    print("Security Researcher · 30 days · 10 decisions per 24-hour window. No automatic billing.")
    print("Alternatively, your own demo service key uses metered API calls.")
    disclose_model()
    print("With yes, Basira counts code exchanges, decisions, saved cases and repeat use")
    print("over 30 days. Type private instead of yes to skip optional lab counting.")
    print("Normal API logging and the free quota or service key billing still apply.")
    print("Neither choice sends a result report. You can share one separately in the dashboard.")
    choice=input("Enable live decisions? Type yes to continue: ").strip().lower()
    if choice not in ("yes","private"):
        sys.exit("Cancelled.")
    return choice=="yes"


def hidden(prompt):
    with warnings.catch_warnings():
        warnings.simplefilter("error", getpass.GetPassWarning)
        try:
            return getpass.getpass(prompt).strip()
        except getpass.GetPassWarning:
            sys.exit("Use an interactive terminal that can hide your input.")


def credentials(count_tests=False):
    print("Press Enter for free setup in the dashboard, or type code for terminal setup.")
    print("For metered access, enter your demo space ID (mem_…) instead.")
    choice=input("Free [Enter], code or demo space ID: ").strip()
    if choice.lower() in ("", "free"):
        return {"setup": True}
    if choice.lower()=="code":
        print("Open your account and get a one-time code at " + cloud.FREE_LINK)
        return cloud.exchange(hidden("Temporary lab code (hidden): "), count_tests=count_tests)
    if not choice.startswith("mem_"):
        sys.exit("Enter free, code or a demo space ID.")
    entity=input("Demo service entity ID: ").strip()
    key=hidden("Service key (hidden): ")
    cloud.Client(choice,entity,key)
    return dict(space=choice,entity=entity,key=key)


def save(data, *, replace=False):
    """Make credentials visible atomically. Never place the temporary code here."""
    global _desktop_session
    if is_desktop():
        if not replace:
            raise FileExistsError("A Desktop session is already running.")
        # All fields are scalars. Replace the snapshot instead of mutating it
        # while another thread is reading the remaining quota.
        _desktop_session = data.copy()
        return
    with tempfile.NamedTemporaryFile("w", dir=SECRET.parent, delete=False) as handle:
        json.dump(data,handle)
    try:
        if replace:
            os.replace(handle.name,SECRET)
        else:
            os.link(handle.name,SECRET)
    finally:
        Path(handle.name).unlink(missing_ok=True)


def main(mode=""):
    if mode not in ("", "--quick", "--link"):
        sys.exit("Use --quick for private setup, --link to reopen, or no arguments for choices.")
    if mode == "--link":
        session = read()
        if not session:
            sys.exit("Run docker compose exec -T console python -B access.py --quick first.")
        print("Private local link. Do not share it.")
        print("http://127.0.0.1:8788/#" + session["ticket"])
        return
    if SECRET.exists():
        sys.exit("Use docker compose exec -T console python -B access.py --link to reopen this session.")
    if mode == "--quick":
        import wire
        try:
            if not wire.call("state").get("watching"):
                raise ValueError()
        except (ValueError, OSError):
            sys.exit("Start both services with docker compose up --wait in the folder containing compose.yaml.")
        print("Private mode. No optional counts. Only enter the code if you agree to live processing.")
        disclose_model()
        print("Service limits and normal API logging apply.")
        count_tests=False
    else:
        if not sys.stdin.isatty():
            sys.exit("Run docker compose exec -T console python -B access.py --quick or use an interactive terminal.")
        count_tests=choose_mode()
    ticket=secrets.token_urlsafe(32)
    try:
        data={"setup":True} if mode=="--quick" else credentials(count_tests)
        save(dict(data,ticket=ticket,count_tests=count_tests))
    except cloud.CloudError as error:
        sys.exit(str(error))
    except FileExistsError:
        sys.exit("Another session was configured concurrently.")
    except OSError:
        sys.exit("Could not save your private local session.")
    print("Open this private link on this computer. Do not share it.")
    print("http://127.0.0.1:8788/#"+ticket)
    if data.get("setup"):
        print("Use the dashboard to get and enter your temporary Basira code.")
    elif "token" in data:
        print("Free lab decisions remaining:",data["remaining"])
    else:
        print("The first incident checks your service key permissions.")
    print("Save reports before stopping the lab with docker compose down -v.")


if __name__=="__main__":
    main(sys.argv[1] if len(sys.argv)==2 else "" if len(sys.argv)==1 else "invalid")
