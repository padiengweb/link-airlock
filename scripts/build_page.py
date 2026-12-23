"""Build docs/index.html, a player for the runs saved in docs/runs-vm.json."""
import json
import sys
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from airlock.detonate import DECOYS  # noqa: E402
from airlock.verdict import took_fake_password  # noqa: E402

DOCS, HOME = "/tmp/home/Documents/", "/tmp/home/"
short = lambda url: url.split("://")[-1]  # noqa: E731


def describe(event):
    """One line for something the opened file did: (text, tone), or None to leave out."""
    kind, target, stopped = event["kind"], event["target"], event["stopped"]
    name = target.split("/")[-1]
    if kind == "run":
        return f"{name} starts running", "bad"
    if kind == "read" and "login" in name:
        return f"Opened {name}, looking for passwords", "bad"
    if kind == "write" and stopped:
        return f"Tried to change the system file {target}", "stopped"
    if kind == "write" and name.endswith(".locked"):
        return f"Locked {name.removesuffix('.locked')}", "bad"
    if kind == "write" and "autostart" in target:
        return "Copied itself to the start-up folder", "bad"
    if kind == "write" and target.startswith(HOME):
        return f"Wrote {target.removeprefix(DOCS).removeprefix(HOME)}", "bad"
    if kind == "connect":
        address, port = target.split(":")
        who = "the main computer" if address == "10.0.2.2" else \
            "another computer on the network" if address.startswith("10.") else "an outside server"
        return f"Tried to connect to {who} ({address}, port {port})", "stopped" if stopped else "bad"
    return None


def beats(run):
    """The run as a list of moments. Each changes the picture, adds a line, or both."""
    out, last_url = [], None
    ran = run.get("detonation")
    bait = run.get("bait") or {}
    lost = (ran or {}).get("damaged", [])  # reading a file in order to lock it is not worth its own line
    events = [(e["t"], 0, "event", e) for e in (ran or {}).get("events", [])
              if not (e["kind"] == "read" and e["target"].split("/")[-1] in lost)]
    frames = [(f["t"], 1, "frame", f) for f in run["frames"] if f["url"] != "about:blank"]
    probes = list(dict.fromkeys(n["host"] for n in run["network"] if n["refused"] == "private address"))
    hops = [h for h in run["hops"][1:] if not run["downloads"]]
    out.append({"line": f"The link opens: {short(run['url'])}", "tone": ""})
    for _, _, kind, item in sorted(events + frames, key=lambda x: x[:2]):
        if kind == "event":
            if said := describe(item):
                out.append({"line": said[0], "tone": said[1]})
            continue
        own = item["label"] not in ("The page", "A made-up password is typed in", "After signing in")
        beat = {"image": item["image"], "where": "Files on the virtual computer" if own and not item["url"].startswith("file:")
                else "Message left by the file" if own else short(item["url"])}
        if own and "before" in item["label"]:
            out.append({"line": f"The page downloads {run['downloads'][0]}", "tone": "bad"})
            beat["line"], beat["tone"] = "The virtual computer opens it, next to six decoy documents", ""
        elif item["label"] == "A made-up password is typed in":
            beat["line"], beat["tone"] = "A made-up email and password are typed in", ""
        elif item["label"] == "The page" and last_url is None:
            for hop in hops:
                if short(hop) != short(item["url"]) and hops.index(hop) < len(hops) - 1:
                    out.append({"line": f"It passes through {short(hop)}", "tone": ""})
            if short(item["url"]) != short(run["url"]):
                beat["line"], beat["tone"] = f"It lands on {short(item['url'])}", ""
        elif item["label"] == "The page" and item["url"] != last_url:
            beat["line"], beat["tone"] = f"The page switches itself to {short(item['url'])}", "bad"
        out.append(beat)
        last_url = item["url"]
    for host in probes:
        out.append({"line": f"The page tries to reach {host} on the internal network", "tone": "stopped"})
    if bait.get("sent_to"):
        who = urlsplit(bait["sent_to"][0]).hostname
        took = took_fake_password(bait)
        out.append({"line": f"{who} {'accepts' if took else 'rejects'} the made-up password", "tone": "bad" if took else ""})
    if run["downloads"] and not ran:
        out.append({"line": f"The link downloads {run['downloads'][0]}. It is not a program, so it is not run", "tone": ""})
    out.append({"line": "The virtual computer is switched off and erased", "tone": "end", "off": True})
    return out


def main():
    runs = []
    for r in json.loads((ROOT / "docs/runs-vm.json").read_text()):
        kept = {k: r[k] for k in ("name", "phishing", "about", "seconds", "action", "score",
                                  "reasons", "host_files_unchanged")}
        kept["ran"] = bool(r.get("detonation"))
        kept["beats"] = beats(r)
        runs.append(kept)
    page = (ROOT / "scripts/page_template.html").read_text()
    page = page.replace("__DATA__", json.dumps({"runs": runs, "files": DECOYS}).replace("<", "\\u003c"))
    (ROOT / "docs/index.html").write_text(page)
    print(f"docs/index.html: {len(page) // 1024} KB, {len(runs)} runs")


if __name__ == "__main__":
    main()
