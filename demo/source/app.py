"""Authenticated local UI and live decision worker. No static response planner."""
import http.server
import json
import os
from pathlib import Path
import re
import secrets
import signal
import threading
import time

import access
import agent
import cloud
import report
import sharing
import wire

WEB = Path(__file__).with_name("web")
ASSETS = {"/":("index.html","text/html"), "/style.css":("style.css","text/css"),
          "/mark.svg":("mark.svg","image/svg+xml"),"/app.js":("app.js","text/javascript")}
for asset in ("basira-landing-flower-hd.webp", "basira-landing-flower-hd-mobile.webp",
              "fonts/archivo-latin.woff2", "fonts/jetbrainsmono-latin.woff2"):
    ASSETS["/"+asset]=(asset,"font/woff2" if asset.endswith(".woff2") else "image/webp")
ALLOWED={"127.0.0.1:8788","localhost:8788"}
DESKTOP_LAB = None


def call(command):
    if DESKTOP_LAB is not None:
        return DESKTOP_LAB.desktop_call(command)
    return wire.call(command)


def allowed_host(host):
    if host in ALLOWED:
        return True
    if not access.is_desktop():
        return False
    # Docker Desktop can assign a different port on the host. Never accept
    # arbitrary names, addresses, userinfo, malformed ports or DNS suffixes.
    match = re.fullmatch(r"(?:127\.0\.0\.1|localhost):([1-9][0-9]{0,4})", host or "")
    return bool(match and int(match[1]) <= 65535)


SHARES = sharing.Shares()
CONNECT_LOCK = threading.Lock()
HISTORY_LOCK = threading.Lock()
HISTORY_CHECKS = {}

def historical_check(auth, ident):
    # No client-submitted dates, text or resource selectors. Only a local saved case.
    import hashlib
    from guard import record
    if not HISTORY_LOCK.acquire(blocking=False):
        return 409, {"error":"A historical check is already running."}
    try:
        state = call("state")
        item = next((r for r in state["cases"] if r["id"] == ident and r["stored"]), None)
        if not item or state.get("pending"):
            return 409, {"error":"Choose a saved report when the lab is idle."}
        now = time.monotonic()
        if now - HISTORY_CHECKS.get(ident, -1000) < 30:
            return 429, {"error":"Wait 30 seconds before another check."}
        if len(HISTORY_CHECKS) > 20:
            HISTORY_CHECKS.clear()
        HISTORY_CHECKS[ident] = now
        digest = hashlib.sha256(record(item).encode()).hexdigest()
        client = (cloud.Client.from_lab(auth) if "token" in auth else
                  cloud.Client(auth["space"], auth["entity"], auth["key"]))
        return 200, dict(client.flashback(ident, digest), number=item["number"])
    except (cloud.CloudError, KeyError, TypeError, ValueError, OSError):
        return 503, {"error":"Historical verification unavailable. No current recall was substituted."}
    finally:
        HISTORY_LOCK.release()



def connect(auth, code, consent=None):
    """Bind the unconfigured console to exactly one verified lab session."""
    if not CONNECT_LOCK.acquire(blocking=False):
        return 409, {"error":"A connection is already in progress."}
    try:
        if auth.get("setup") is not True or access.read() != auth:
            return 409, {"error":"This console is already configured."}
        if cloud.model_status()=="invalid":
            return 400, {"error":"Check the model settings and the mounted key before connecting."}
        if consent is not None and (not auth.get("pairing") or consent != "counts-v1"):
            return 400, {"error":"Invalid counting preference."}
        counts = auth["count_tests"] is True or consent == "counts-v1"
        session = cloud.exchange(code, count_tests=counts)
        access.save(dict(session, ticket=auth["ticket"], count_tests=counts), replace=True)
        return 200, {"ok":True}
    except cloud.CloudError as error:
        return 400, {"error":str(error)}
    finally:
        CONNECT_LOCK.release()


def unique_fields(pairs):
    if len(dict(pairs)) != len(pairs):
        raise ValueError
    return dict(pairs)


def worker():
    previous=None
    while True:
        time.sleep(.25)
        job=None
        try:
            auth=access.read()
            if not auth or auth.get("setup"): continue
            free = "token" in auth
            if previous!=auth["ticket"]:
                if "error" in call("arm_free" if free else "arm"): continue
                previous=auth["ticket"]
            job=call("job")
            if job:
                if free:
                    client=cloud.Client.from_lab(auth)
                    try:
                        agent.handle(job,client,call)
                    finally:
                        if (client.remaining,client.expires_at)!=(auth["remaining"],auth["expires_at"]):
                            access.save(dict(auth,remaining=client.remaining,
                                             expires_at=client.expires_at),replace=True)
                else:
                    client=cloud.Client(auth["space"],auth["entity"],auth["key"],
                                        count_tests=auth.get("count_tests") is True)
                    agent.handle(job,client,call)
        except Exception:
            if job:
                try:
                    call({"op":"failure","id":job["id"],"detail":"The live connector was interrupted. Check the lab."})
                except (OSError,ValueError):
                    pass


class Console(http.server.BaseHTTPRequestHandler):
    server_version = "BasiraLab"
    sys_version = ""
    timeout = 6

    def log_message(self, *_):
        pass

    def send_error(self, code, message=None, explain=None):
        # BaseHTTPRequestHandler can include an invalid request line in its
        # error page. Never echo user input, even on a malformed request.
        self.close_connection = True
        self.error(code, "Invalid console request.")

    def reply(self, body, mime="application/json", status=200, disposition=None):
        data = body if isinstance(body, bytes) else json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", mime + ("; charset=utf-8" if mime.startswith("text/") or mime=="application/json" else ""))
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("Referrer-Policy", "no-referrer")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cross-Origin-Resource-Policy", "same-origin")
        self.send_header("X-Frame-Options", "DENY")
        style = "'unsafe-inline'" if disposition and mime == "text/html" else "'self'"
        self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'self'; "
                         f"style-src {style}; img-src 'self'; font-src 'self' data:; connect-src 'self'; base-uri 'none'; "
                         "frame-ancestors 'none'; form-action 'none'")
        if disposition:
            self.send_header("Content-Disposition", disposition)
        self.end_headers()
        self.wfile.write(data)

    def error(self, status, message):
        self.reply({"error": message}, status=status)

    def single_header(self, name):
        if hasattr(self.headers, "get_all") and len(self.headers.get_all(name, [])) != 1:
            return None
        return self.headers.get(name)

    def local_request(self, *, post=False):
        host = self.single_header("Host")
        # A normal same-origin GET need not send Origin. If present it must
        # match exactly, including the port. POST always requires it.
        return allowed_host(host) and (
            (not post and "Origin" not in self.headers)
            or self.single_header("Origin") == "http://" + host)

    def authorized_session(self):
        ticket = self.single_header("X-Lab-Ticket")
        if not ticket or not ticket.isascii() or not self.local_request():
            return None
        auth=access.read()
        if auth and secrets.compare_digest(ticket,auth["ticket"]):
            return auth
        return None

    def do_GET(self):
        if not self.local_request():
            return self.error(403,"Use the local console.")
        try:
            if self.path in ASSETS:
                name,mime=ASSETS[self.path]
                return self.reply((WEB/name).read_bytes(),mime)
            if self.path in ("/health", "/setup-status"):
                desktop = access.is_desktop()
                ready = DESKTOP_LAB is not None if desktop else wire.CHANNEL.is_socket()
                if self.path=="/health":
                    return self.reply({"ok":ready},status=200 if ready else 503)
                if desktop:
                    return self.reply({"guard":ready, "configured":True, "desktop":True})
                return self.reply({"guard":ready,"configured":access.SECRET.is_file()})
            auth=self.authorized_session()
            if not auth:
                return self.error(403, "Open the newest private link from the container logs."
                                  if access.is_desktop() else "Open the private link from the terminal.")
            if self.path=="/api/state":
                settings={"count_tests":auth.get("count_tests") is True}
                if access.is_desktop():
                    settings["desktop"] = True
                model=cloud.model_status()
                if model != "sawm":
                    settings["model_provider"]=model
                if auth.get("setup"):
                    if auth.get("pairing") is True:
                        settings["pairing"] = True
                    return self.reply(dict(settings,requires_code=True))
                if "token" in auth:
                    settings.update(free=True, remaining=auth["remaining"],
                                    expired=auth["expires_at"] <= time.time())
                return self.reply({**call("state"), **settings})
            if auth.get("setup"):
                return self.error(403,"Connect your Basira account first.")
            share = re.fullmatch(r"/share/([0-9a-f]{32})", self.path)
            if share:
                code, payload = SHARES.handle(call("state")["cases"], share[1])
                return self.reply(payload, status=code)
            matched=re.fullmatch(r"/report/([0-9a-f]{32})\.(html|json|eml)",self.path)
            if matched:
                ref,fmt=matched.groups()
                item=next((x for x in call("state")["cases"] if x["id"]==ref),None)
                if item:
                    mime={"html":"text/html","json":"application/json","eml":"message/rfc822"}[fmt]
                    if cloud.model_status() != "sawm":
                        item=dict(item,inference_provider=cloud.model_status())
                    return self.reply(report.render(item,fmt),mime,
                        disposition=f'attachment; filename="Basira-{item["number"]:03}.{fmt}"')
            self.error(404,"Unknown report or page.")
        except (OSError,ValueError):
            self.error(503,"Laboratory unavailable.")

    def do_POST(self):
        auth=self.authorized_session()
        if not (auth and self.local_request(post=True)
                and self.single_header("X-Lab-Action")=="1" and "Transfer-Encoding" not in self.headers):
            return self.error(403,"Use the authenticated console.")
        try:
            size=int(self.headers.get("Content-Length","0"))
            if self.path == "/api/metrics":
                if (not 0 < size <= 512 or self.single_header("Content-Length") != str(size)
                        or not self.single_header("Content-Type")
                        or self.headers.get_content_type() != "application/json"):
                    return self.error(400, "Invalid metrics request.")
                try:
                    data = json.loads(self.rfile.read(size), object_pairs_hook=unique_fields)
                    if type(data) is not dict:
                        raise ValueError
                except (ValueError, RecursionError):
                    return self.error(400, "Invalid metrics request.")
                import metrics
                code, payload = metrics.handle(data, desktop=access.is_desktop())
                return self.reply(payload, status=code)
            if self.path=="/api/connect":
                if (not 0<size<=256 or len(self.headers.get_all("Content-Length",[]))!=1 or
                        self.headers.get_content_type()!="application/json"):
                    return self.error(400,"Invalid connection request.")
                data=json.loads(self.rfile.read(size),object_pairs_hook=unique_fields)
                if (type(data) is not dict or set(data) not in ({"code"}, {"code","consent"})
                        or type(data["code"]) is not str
                        or ("consent" in data and data["consent"] != "counts-v1")):
                    return self.error(400,"Enter the temporary code from Basira.")
                code,payload=connect(auth,data["code"],data.get("consent"))
                return self.reply(payload,status=code)
            if auth.get("setup"):
                return self.error(403,"Connect your Basira account first.")
            share = re.fullmatch(r"/share/([0-9a-f]{32})", self.path)
            if share:
                if (not 0 < size <= 1024 or len(self.headers.get_all("Content-Length", [])) != 1
                        or self.headers.get_content_type() != "application/json"):
                    return self.error(400, "Invalid sharing request.")
                try:
                    data = json.loads(self.rfile.read(size), object_pairs_hook=unique_fields)
                    if type(data) is not dict:
                        raise ValueError
                except (ValueError, RecursionError):
                    return self.error(400, "Invalid sharing request.")
                code, payload = SHARES.handle(call("state")["cases"], share[1], data)
                return self.reply(payload, status=code)
            historical = re.fullmatch(r"/api/flashback/([0-9a-f]{32})", self.path)
            if historical and size == 0 and len(self.headers.get_all("Content-Length", [])) <= 1:
                code, payload = historical_check(auth, historical[1])
                return self.reply(payload, status=code)
            own = re.fullmatch(r"/api/own/([0-9a-f]{32})", self.path)
            if own and size == 0 and len(self.headers.get_all("Content-Length", [])) <= 1:
                result = call({"op": "own", "id": own[1]})
            elif self.path=="/api/mandate" and 0<size<=2500 and self.headers.get_content_type()=="application/json":
                data=json.loads(self.rfile.read(size),object_pairs_hook=unique_fields)
                if not isinstance(data,dict) or set(data)!={"allow","instruction"}:
                    raise ValueError
                if "token" in auth and data["instruction"]!=call("state")["instruction"]:
                    return self.error(400,"Free lab guidance is fixed. Choose delegated actions only.")
                result=call({"op":"mandate",**data})
            elif self.path in {"/api/"+x for x in ("recover","outage","maintenance","integrity","file","access","revoked")} and size==0:
                if "token" in auth and self.path!="/api/recover":
                    if auth["expires_at"]<=time.time():
                        return self.error(409,"This free session expired. Save reports before restarting.")
                    if auth["remaining"]==0:
                        return self.error(409,"No free lab decisions remain.")
                # The UI can submit a test before the worker's first 250 ms poll.
                # Arming is idempotent and can never change an existing authority mode.
                if self.path!="/api/recover":
                    armed=call("arm_free" if "token" in auth else "arm")
                    if armed.get("ok") is not True:
                        return self.error(409,"The local guard is not ready. Check the console session.")
                result=call(self.path.split("/")[-1])
            else:
                return self.error(400,"Unknown or invalid request.")
            return self.reply(result,status=409 if "error" in result else 200)
        except (RecursionError,ValueError):
            self.error(400,"Invalid connection request." if self.path=="/api/connect" else "Invalid mandate.")
        except OSError:
            self.error(503,"Laboratory unavailable.")


def start_local():
    """Prepare a fresh loopback session only. Enrollment requires browser consent."""
    if not call("state").get("watching") or access.SECRET.exists():
        raise SystemExit("Start a fresh pair of services with the quick Compose file.")
    ticket = secrets.token_urlsafe(32)
    access.save(dict(setup=True, pairing=True, ticket=ticket, count_tests=False))
    print("SAWM Defense 1.6.2 | Open this private link on this computer only.", flush=True)
    print("http://127.0.0.1:8788/#" + ticket, flush=True)
    print("Keep this terminal open. Export reports before Ctrl+C. No account is created until you agree.",flush=True)
    print("Lost the link? For the default quick setup, use another terminal on this computer.", flush=True)
    print("docker compose -p sawm-defense-quick exec -T console python -B access.py --link", flush=True)


def standalone_help():
    """A manually started Compose console must never silently replace its guard."""
    print("SAWM Defense needs a separate, isolated guard. No account has been created.", flush=True)
    print("Stop this standalone container to free port 8788. With Git and Docker Compose installed,", flush=True)
    print("run the following command on your computer to start both services from the current main branch.", flush=True)
    print('docker compose -f "https://github.com/SAWM-io/sawm-defense.git#main:demo/quick.yaml" up', flush=True)
    print("Prefer a pinned version or a local file? Follow the official README.", flush=True)
    print("https://github.com/SAWM-io/sawm-defense/tree/main/demo", flush=True)
    print("Open the private link printed by Compose on this computer. Keep it private.", flush=True)


def start_desktop():
    """A single disposable container with a lab guard and no session files."""
    global DESKTOP_LAB
    if DESKTOP_LAB is not None or access.is_desktop() or wire.CHANNEL.exists():
        raise SystemExit("Use a fresh Desktop container without attached volumes.")
    from guard import Lab
    os.umask(0o077)
    DESKTOP_LAB = Lab.desktop()
    ticket = access.begin_desktop()
    threading.Thread(target=DESKTOP_LAB.run, daemon=True).start()
    print("SAWM Defense 1.6.2 | Desktop lab. Use the newest private link on this computer only.", flush=True)
    print("http://127.0.0.1:8788/#" + ticket, flush=True)
    print("If Docker mapped another host port, replace only 8788 in the link with that port.", flush=True)
    print("No port listed? Run a new container with host port 8788 mapped to 8788/tcp.", flush=True)
    print("Keep these logs private. No account is created until you agree.", flush=True)
    print("Export reports before stopping. Restarting creates a new private session.", flush=True)


def stop_desktop(*_):
    # Python may run as PID 1 under the Docker Desktop Run button.
    raise SystemExit(0)


def main(args):
    if args not in ([], ["--start"], ["--desktop"]):
        raise SystemExit("Use --desktop for a single container or --start with the quick Compose file.")
    with http.server.ThreadingHTTPServer(("0.0.0.0",8788),Console) as server:
        try:
            if args == ["--desktop"]:
                signal.signal(signal.SIGTERM, stop_desktop)
                start_desktop()
            elif not wire.CHANNEL.is_socket():
                standalone_help()
            elif args == ["--start"]:
                start_local()
            threading.Thread(target=worker,daemon=True).start()
            server.serve_forever()
        finally:
            if DESKTOP_LAB is not None:
                with DESKTOP_LAB.lock:
                    DESKTOP_LAB.stop()


if __name__=="__main__":
    import sys
    main(sys.argv[1:])
