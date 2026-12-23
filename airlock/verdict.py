"""Decide allow, warn or block from what the sandbox saw."""
import ipaddress
import re
from dataclasses import dataclass, field
from urllib.parse import urlsplit

from . import config


@dataclass
class Verdict:
    action: str                 # allow, warn or block
    score: int
    reasons: list = field(default_factory=list)   # (points, sentence)


def host_of(url):
    try:
        return (urlsplit(url or "").hostname or "").lower()
    except ValueError:
        return ""


def base(host):
    """Last two labels. Simple, and wrong for suffixes such as .co.uk."""
    return ".".join(host.split(".")[-2:])


def belongs(host, domains):
    return any(host == d or host.endswith("." + d) for d in domains)


def edit_distance(a, b):
    row = list(range(len(b) + 1))
    for i, ca in enumerate(a, 1):
        prev, row[0] = row[0], i
        for j, cb in enumerate(b, 1):
            prev, row[j] = row[j], min(row[j] + 1, row[j - 1] + 1, prev + (ca != cb))
    return row[-1]


def imitated_brand(host):
    """Name the brand a domain imitates: paypa1.com, northbank-secure.example."""
    if not host or any(belongs(host, real) for real in config.BRANDS.values()):
        return None
    for label in re.split(r"[.\-]", host):
        plain = label.replace("rn", "m").translate(str.maketrans("01345", "oleas"))
        for brand in config.BRANDS:
            if brand in (label, plain) or (len(label) >= 6 and edit_distance(label, brand) == 1):
                return brand
    return None


def is_private(host):
    try:
        return not ipaddress.ip_address(host).is_global
    except ValueError:
        return host == "localhost"


def took_fake_password(bait):
    """True if the made-up password was sent and the login step then ended.

    Fake pages cannot tell a wrong password from a right one, so they accept it,
    often forwarding the visitor to the real site. An error page proves nothing.
    """
    if not bait or not bait["sent_to"] or not bait["ended_at"].startswith("http"):
        return False
    moved_away = base(host_of(bait["ended_at"])) not in {base(host_of(u)) for u in bait["sent_to"]}
    return moved_away or not bait["still_asks"]


def judge(report):
    reasons = []

    def add(points, sentence):
        reasons.append((points, sentence))

    # Anything that points at the internal network counts even if the page broke.
    inward = [n["host"] for n in report.get("network", [])
              if n["refused"] == "private address" or (n["refused"] and is_private(n["host"]))]
    if inward:
        add(50, f"The page tried to reach an internal address ({inward[0]}). It was refused.")

    page = report.get("page") or {}
    downloads = report.get("downloads") or []
    if report.get("error") or not (page.get("url", "").startswith("http") or downloads):
        why = report.get("error") or "the page did not load"
        score = min(100, sum(p for p, _ in reasons))
        # Failing to look is never treated as safe.
        return Verdict("block" if score >= config.BLOCK_AT else "warn", score,
                       [*reasons, (0, f"The link could not be checked: {why}.")])

    hops = report.get("hops") or [page["url"]]
    host = host_of(page.get("url")) or host_of(hops[-1])
    for name in dict.fromkeys(map(host_of, [*hops, page.get("url")])):
        if brand := imitated_brand(name):
            add(35, f"{name} imitates {brand} but does not belong to it.")
            break
    sites = list(dict.fromkeys(base(host_of(h)) for h in hops))
    if len(sites) > 2:
        add(10, "The link passed through several sites: " + " to ".join(sites) + ".")
    try:
        ipaddress.ip_address(host)
        add(20, f"The page is on a bare IP address ({host}), not a named site.")
    except ValueError:
        pass

    if page.get("asks_phrase"):
        add(50, "The page asks for a wallet recovery phrase. No real service needs it.")
    if page.get("password"):
        words = (page.get("title", "") + " " + page.get("text", "")).lower()
        for brand, real in config.BRANDS.items():
            if re.search(rf"\b{brand}\b", words) and not belongs(host, real):
                add(35, f"A login page uses the name {brand} on {host}, which is not a {brand} site.")
                break
        target = host_of(page.get("sends_to"))
        if target and base(target) != base(host):
            add(20, f"The login form sends the password to another site ({target}).")
    if took_fake_password(report.get("bait")):
        add(40, "The page took a made-up password and moved on. Real login pages reject it.")

    for name in downloads:
        risky = name.lower().endswith(config.RISKY_DOWNLOADS)
        add(50 if risky else 10, f"The link starts a download without asking ({name}).")
        break

    if ran := report.get("detonation"):
        events = ran["events"]
        if ran["damaged"]:
            add(50, f"Opened on the virtual computer, the file destroyed {len(ran['damaged'])} of {ran['decoys']} decoy documents.")
        if any(e["kind"] == "read" and "login" in e["target"] for e in events) and not ran["damaged"]:
            add(30, "It went straight to a decoy file of saved logins.")
        if any(e["kind"] == "write" and "autostart" in e["target"] for e in events):
            add(30, "It copied itself to a place that starts programs automatically.")
        if any(e["kind"] == "connect" and is_private(e["target"].split(":")[0]) for e in events):
            add(30, "It tried to connect to other computers on the network.")
        if any(e["kind"] == "write" and e["stopped"] and e["target"].startswith(("/usr", "/etc", "/bin")) for e in events):
            add(20, "It tried to change system files.")

    score = min(100, sum(p for p, _ in reasons))
    action = "block" if score >= config.BLOCK_AT else "warn" if score >= config.WARN_AT else "allow"
    return Verdict(action, score, sorted(reasons, key=lambda r: -r[0]))
