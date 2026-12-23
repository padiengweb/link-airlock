"""Runs INSIDE the virtual computer: open a downloaded file and watch it.

The file gets a home folder of decoy documents. strace, a standard Linux tool,
records what it asks the system to do, so the record does not depend on anything
the file says about itself.
"""
import html
import os
import re
import signal
import subprocess
import time
from pathlib import Path

HOME = Path("/tmp/home")
DOCS = HOME / "Documents"
DECOYS = ["budget-2027.xlsx", "customer-list.csv", "family-photo.jpg", "payroll.xlsx",
          "saved-logins.txt", "tax-return.pdf"]
CALLS = "execve,openat,rename,renameat2,unlink,unlinkat,connect,sendto"
LINE = re.compile(r"^\d+\s+([\d.]+) (\w+)\((.*)\)\s+= (-?\d+)(?: (E\w+))?")


def plant():
    DOCS.mkdir(parents=True)
    for name in DECOYS:
        (DOCS / name).write_text(f"DECOY file {name}. It holds nothing real.\n")


def understand(log, began, program):
    """Turn strace's log into plain events. Ordinary start-up reads are left out."""
    events, pending = [], {}
    for line in log.splitlines():
        match = LINE.match(line)
        if not match:
            continue
        when, call, args, result, error = match.groups()
        when, failed = round(float(when) - began, 1), int(result) < 0
        paths = re.findall(r'"([^"]*)"', args)

        def add(kind, target):
            event = {"t": when, "kind": kind, "target": target, "stopped": failed, "error": error or ""}
            if not any(e["kind"] == kind and e["target"] == target for e in events):
                events.append(event)
            return event

        path = paths[0] if paths else ""
        if call == "execve" and path == program:
            add("run", path)
        elif call == "openat":
            if "O_WRONLY" in args or "O_RDWR" in args:
                if not path.startswith(("/dev/", "/proc/")):
                    add("write", path)
            elif not failed and path.startswith(str(DOCS) + "/"):
                add("read", path)
        elif call.startswith("unlink") and not failed:
            add("delete", path)
        elif call.startswith("rename") and not failed:
            add("write", paths[-1])
        elif call == "connect" and (found := re.search(r'htons\((\d+)\).*?"([\d.]+)"', args)):
            event = add("connect", f"{found[2]}:{found[1]}")
            event["stopped"] = True  # until data is seen to flow
            pending[args.split(",")[0]] = event
        elif call == "sendto" and not failed and args.split(",")[0] in pending:
            pending[args.split(",")[0]]["stopped"] = False
    return events


def inventory():
    """Every file now in the decoy home folder."""
    return sorted(str(p.relative_to(HOME)) for p in HOME.rglob("*") if p.is_file())


def folder_page():
    """A picture of the decoy folder, drawn from what is really in it now."""
    tiles = ""
    for path in sorted(DOCS.iterdir()):
        locked = path.name.endswith(".locked")
        color = "#c0281c" if locked else "#2f6f9f"
        tiles += (f'<div><i style="background:{color}">{"LOCKED" if locked else html.escape(path.suffix[1:4].upper())}</i>'
                  f"<span>{html.escape(path.name)}</span></div>")
    extra = "".join(f"<li>{html.escape(n)}</li>" for n in inventory() if not n.startswith("Documents/"))
    if extra:
        extra = f"<h1>New files outside Documents</h1><ul>{extra}</ul>"
    return ("<style>ul{margin:0;color:#c0281c;font-weight:700}body{margin:0;height:100vh;background:#235a6b;font:18px sans-serif;padding:36px;box-sizing:border-box}"
            "main{background:#fff;border-radius:8px;padding:0 28px 28px;min-height:480px}h1{font-size:20px;padding:18px 0;margin:0}"
            "section{display:grid;grid-template-columns:repeat(4,1fr);gap:26px 14px;text-align:center}"
            "i{display:grid;place-content:center;width:92px;height:112px;margin:0 auto 8px;border-radius:6px;color:#fff;"
            "font:700 17px sans-serif}span{overflow-wrap:anywhere}</style>"
            f"<main><h1>Documents</h1><section>{tiles}</section>{extra}</main>")


def detonate(program, frame, limit):
    """Run the file. frame(label, html or None, url or None) takes a picture."""
    plant()
    os.chmod(program, 0o700)
    frame("The decoy documents before the file is opened", folder_page())
    log = Path("/tmp/trace.log")
    began = time.time()
    process = subprocess.Popen(
        ["/usr/bin/strace", "-f", "-ttt", "-s", "200", "-e", "trace=" + CALLS, "-o", str(log), program],
        cwd=HOME, env={"HOME": str(HOME), "PATH": "/usr/bin:/bin"}, start_new_session=True,
        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    shown = inventory()
    while process.poll() is None and time.time() - began < limit:
        time.sleep(0.3)
        now = inventory()
        if now != shown:
            shown = now
            frame("The files change", folder_page())
    if process.poll() is None:
        os.killpg(process.pid, signal.SIGKILL)
    process.wait()
    frame("The decoy documents afterwards", folder_page())
    for path in sorted(DOCS.glob("*.html")):
        if path.name not in DECOYS:
            frame("The file left this message", None, path.as_uri())
    after = set(os.listdir(DOCS))
    return {"events": understand(log.read_text(errors="replace"), began, program),
            "began": began, "decoys": len(DECOYS),
            "damaged": [n for n in DECOYS if n not in after or not (DOCS / n).read_text(errors="replace").startswith("DECOY")]}
