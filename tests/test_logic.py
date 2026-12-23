"""Fast tests: no browser needed."""
import socket

import pytest

from airlock import mail
from airlock.egress import Egress
from airlock.gate import result_page
from airlock.verdict import Verdict, imitated_brand, judge

KEY = b"k" * 32


def report(**changes):
    page = {"url": "http://shop.example/", "title": "", "text": "", "password": False}
    page.update(changes.pop("page", {}))
    return {"page": page, "hops": ["http://shop.example/"], "downloads": [], "network": [], "bait": None, **changes}


def test_plain_page_is_allowed():
    assert judge(report()).action == "allow"


def test_a_link_that_cannot_be_checked_is_never_allowed():
    assert judge({"error": "crashed", "network": []}).action == "warn"
    assert judge(report(page={"url": "chrome-error://chromewebdata/"})).action == "warn"


def test_internal_probe_blocks_even_if_the_page_then_breaks():
    probe = [{"host": "10.0.0.5", "refused": "private address"}]
    assert judge({"error": "crashed", "network": probe}).action == "block"


@pytest.mark.parametrize("ended,still_asks,points", [
    ("http://shop.example/home", False, 40),     # accepted anything
    ("http://realbank.example/login", True, 40), # forwarded to the real site
    ("http://shop.example/login", True, 0),      # rejected it, as a real site does
    ("chrome-error://chromewebdata/", False, 0), # an error proves nothing
])
def test_made_up_password(ended, still_asks, points):
    bait = {"sent_to": ["http://shop.example/login"], "ended_at": ended, "still_asks": still_asks}
    assert judge(report(page={"password": True}, bait=bait)).score == points


def test_lookalike_names():
    assert imitated_brand("paypa1.com") == "paypal"
    assert imitated_brand("rnicrosoft.com") == "microsoft"
    assert imitated_brand("www.paypal.com") is None
    assert imitated_brand("example.org") is None


@pytest.mark.parametrize("host", ["127.0.0.1", "10.1.2.3", "192.168.1.1", "169.254.169.254", "::1", "localhost"])
def test_filter_refuses_internal_addresses(tmp_path, host):
    egress = Egress(tmp_path / "s")
    with pytest.raises(PermissionError):
        egress.route(host, 80)
    egress.close()


def test_filter_checks_the_address_behind_a_name(tmp_path, monkeypatch):
    answer = [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("192.168.0.9", 80))]
    monkeypatch.setattr(socket, "getaddrinfo", lambda *a, **k: answer)
    egress = Egress(tmp_path / "s")
    with pytest.raises(PermissionError):
        egress.route("innocent.example", 80)
    egress.close()


def test_filter_refuses_other_ports(tmp_path):
    egress = Egress(tmp_path / "s")
    with pytest.raises(PermissionError):
        egress.route("8.8.8.8", 22)
    egress.close()


def test_email_links_are_rewritten_and_recoverable():
    raw = (b"Content-Type: text/html; charset=utf-8\n\n"
           b'<a href="https://a.example/x?b=1&amp;c=2">Open</a>')
    new, links = mail.rewrite(raw, "http://gate", KEY)
    assert links == ["https://a.example/x?b=1&c=2"]
    assert b"https://a.example" not in new and b"http://gate/open?u=" in new
    _, plain = mail.rewrite(b"Content-Type: text/plain\n\nSee https://a.example/x.", "http://gate", KEY)
    assert plain == ["https://a.example/x"]


def test_forged_gate_links_are_refused():
    query = mail.wrap("https://a.example/", "", KEY).split("?u=")[1]
    token, signature = query.split("&s=")
    assert mail.unwrap(token, signature, KEY) == "https://a.example/"
    assert mail.unwrap(token, "0" * 32, KEY) is None
    assert mail.unwrap("%%%", signature, KEY) is None


def test_result_page_escapes_what_the_attacker_controls():
    page = result_page('http://x/"><script>', Verdict("warn", 0, [(0, "<img src=x>")]), {})
    assert "<script>" not in page and "<img src=x>" not in page
