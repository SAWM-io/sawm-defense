"""Read the checkout and optionally a stopped Docker container. Never start the image."""
import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import tarfile

HERE = Path(__file__).resolve().parent
SOURCE = HERE.parent / "source"


def check(ok, reason):
    if not ok:
        raise SystemExit(reason)


def review_sources():
    files = {}
    for path in SOURCE.rglob("*"):
        check(not path.is_symlink(), "Unexpected symlink in source")
        if path.is_file():
            files[path.relative_to(SOURCE).as_posix()] = hashlib.sha256(path.read_bytes()).hexdigest()
    check((HERE / "Dockerfile").read_bytes() == (SOURCE / "Dockerfile").read_bytes(),
          "Build instructions differ")
    del files["Dockerfile"], files[".dockerignore"]
    table = "".join(f"{files[name]}  {name}\n" for name in sorted(files))
    check(table == (HERE / "app.sha256").read_text(), "Source inventory mismatch")
    image = (HERE / "image.txt").read_text().strip()
    check(re.fullmatch(r"hajjar/basira-defense-agent@sha256:[a-f0-9]{64}", image), "Invalid image pin")
    for name in ("quick.yaml", "compose.yaml", "server/compose.server.yaml", "host/compose.host.yaml"):
        lines = (HERE.parent / name).read_text().splitlines()
        refs = [row.strip()[6:].strip().strip('"') for row in lines if row.strip().startswith("image:")]
        check(refs == [image], "Image pin differs in " + name)
    print(f"Checkout matches all {len(files)} application hashes and four image references.")
    return files, image


def docker(*args):
    return subprocess.check_output(["docker", *args], timeout=90).decode().strip()


def review_image(files, image):
    # The release digest comes only from the reviewed image.txt. No tag resolution.
    meta = json.loads(docker("image", "inspect", image))[0]
    cfg = meta["Config"]
    check(cfg["User"] == "10001:10001" and cfg["WorkingDir"] == "/app" and
          not cfg.get("Entrypoint") and not cfg.get("Volumes") and
          cfg["Cmd"] == ["python", "-Bu", "app.py", "--desktop"] and
          set(cfg["ExposedPorts"]) == {"8788/tcp"}, "Unexpected image configuration")
    seen = set()
    container = docker("create", "--pull=never", "--network=none", image)
    check(re.fullmatch("[a-f0-9]{64}", container), "Unexpected container ID")
    try:
        # Stream the tar, never extract paths to disk or import code from the image.
        with subprocess.Popen(["docker", "cp", container + ":/app/.", "-"],
                              stdout=subprocess.PIPE) as proc:
            with tarfile.open(fileobj=proc.stdout, mode="r|") as archive:
                for entry in archive:
                    name = entry.name.removeprefix("./")
                    if entry.isdir():
                        check(name in ("", ".", "web", "web/fonts", "vendor"), "Unexpected directory")
                        continue
                    check(entry.isfile() and name in files and name not in seen,
                          "Unexpected path, link or duplicate in /app")
                    check(entry.size == (SOURCE / name).stat().st_size, "Unexpected size in /app")
                    check(hashlib.sha256(archive.extractfile(entry).read()).hexdigest() == files[name],
                          "Content mismatch in /app")
                    seen.add(name)
            proc.stdout.read()
            check(proc.wait(timeout=45) == 0, "Failed to read container")
        check(seen == set(files), "Incomplete image")
        print(f"Linux {meta['Architecture']} matches all {len(seen)} files. Container never started.")
    finally:
        docker("rm", "-v", container)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--image", action="store_true", help="also check a previously pulled image")
    args = parser.parse_args()
    inventory, reference = review_sources()
    if args.image:
        review_image(inventory, reference)
