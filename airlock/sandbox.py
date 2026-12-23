"""Open a link in a fresh, isolated browser, collect the report, destroy it all.

Two kinds of isolation:
  vm   a separate virtual computer with its own kernel (stronger, see vm.py)
  box  a bubblewrap sandbox on this computer's kernel (faster)
"""
import json
import os
import shutil
import subprocess
import tempfile
import threading
from pathlib import Path

from . import config, vm
from .egress import Egress

MAX_REPORT = 10_000_000  # bytes
INSIDE = Path(__file__).with_name("inside.py")
READ_ONLY = ["/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc/fonts",
             "/etc/ssl/certs", "/etc/ld.so.cache", "/etc/alternatives"]


def find_chrome():
    if path := os.environ.get("AIRLOCK_CHROME"):
        return os.path.realpath(path)
    for name in ("google-chrome", "google-chrome-stable", "chromium"):
        if path := shutil.which(name):
            return os.path.realpath(path)
    raise RuntimeError("Google Chrome or Chromium is needed")


def command(work, shared, inner):
    """The bubblewrap command line. Only what is listed here exists inside."""
    args = ["bwrap", "--unshare-all", "--unshare-user", "--uid", "1000", "--gid", "1000",
            "--die-with-parent", "--new-session", "--cap-drop", "ALL", "--clearenv",
            "--setenv", "PATH", "/usr/local/bin:/usr/bin:/bin", "--setenv", "HOME", "/tmp",
            "--hostname", "sandbox", "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp"]
    for path in READ_ONLY:
        args += ["--ro-bind-try", path, path]
    return args + [*shared, "--bind", str(work / "egress.sock"), "/run/egress.sock", "--", *inner]


def box(work, job):
    chrome = find_chrome()
    shared = ["--ro-bind", str(INSIDE), "/run/inside.py"]
    if not chrome.startswith("/usr/"):
        folder = str(Path(chrome).parent)
        shared += ["--ro-bind", folder, folder]
    return shared, ["python3", "-I", "/run/inside.py", json.dumps({**job, "binary": chrome})]


def choose(isolation):
    """auto uses the virtual computer when this machine can run it at full speed."""
    if isolation == "auto":
        return "vm" if vm.available() and vm.has_kvm() else "box"
    if isolation == "vm" and not vm.available():
        raise RuntimeError("the virtual computer is not set up: run scripts/build_vm.py")
    return isolation


def collect(args, limit):
    """Start the sandbox, read its report, and stop it at the time limit.

    The report comes from a machine a hostile page may control, so its size is
    capped and anything unexpected counts as "could not be checked".
    """
    late = threading.Event()
    with tempfile.TemporaryFile() as problems:
        process = subprocess.Popen(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=problems)
        timer = threading.Timer(limit, lambda: (late.set(), process.kill()))
        timer.start()
        try:
            data = process.stdout.read(MAX_REPORT)
        finally:
            timer.cancel()
            process.kill()
            process.wait()
            process.stdout.close()
        if late.is_set():
            return {"error": "the page kept the sandbox busy until its time limit"}
        if not data:
            problems.seek(0)
            return {"error": "the sandbox did not start: " + problems.read()[-300:].decode("utf-8", "replace").strip()}
    try:
        report = json.loads(data)
    except ValueError:
        report = None
    return report if isinstance(report, dict) else {"error": "the sandbox returned an unreadable report"}


def run(url, lab=None, bait=False, isolation="auto", detonate=False):
    """Open url in a fresh sandbox. Returns the report, with the egress log added."""
    if not url.lower().startswith(("http://", "https://")):
        return {"error": "only http and https links can be opened"}
    isolation = choose(isolation)
    # Without hardware support the virtual computer is emulated, which is much slower.
    patience = config.EMULATED_PATIENCE if isolation == "vm" and not vm.has_kvm() else 1
    job = {"url": url, "watch": config.WATCH_SECONDS * patience, "bait": bait, "patience": patience,
           "detonate": detonate and isolation == "vm"}  # downloads are never opened in the box
    with tempfile.TemporaryDirectory(prefix="airlock-") as folder:
        work = Path(folder)
        egress = Egress(work / "egress.sock", lab)
        shared, inner = (vm.prepare if isolation == "vm" else box)(work, job)
        try:
            report = collect(command(work, shared, inner), config.RUN_LIMIT_SECONDS * patience)
        finally:
            egress.close()
        report["network"] = egress.log
        report["isolation"] = isolation
        return report
