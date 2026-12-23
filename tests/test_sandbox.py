"""Slow tests: start the real sandbox. They need Linux, bubblewrap and Chrome."""
import json
import os
import shutil
import subprocess
import threading
import urllib.error
import urllib.request

import pytest

from airlock import mail
from airlock.gate import make_server
from airlock.sandbox import command, run
from airlock.verdict import judge
from lab import site

pytestmark = pytest.mark.skipif(not shutil.which("bwrap"), reason="needs bubblewrap")

PROBE = """
import json, os, socket
def attempt(f):
    try: f(); return "worked"
    except OSError as e: return type(e).__name__
print(json.dumps({
    "interfaces": [n for _, n in socket.if_nameindex()],
    "direct": attempt(lambda: socket.create_connection(("1.1.1.1", 80), 2)),
    "write": attempt(lambda: open("/usr/x", "w")),
    "home": os.path.exists("/home") or os.path.exists("/root"),
    "secret": "AIRLOCK_TEST_SECRET" in os.environ,
    "processes": len([p for p in os.listdir("/proc") if p.isdigit()]),
}))
"""


@pytest.fixture(scope="module")
def lab():
    server, setting = site.start()
    yield setting
    server.shutdown()


def test_nothing_of_the_host_is_reachable_from_inside(tmp_path, monkeypatch):
    monkeypatch.setenv("AIRLOCK_TEST_SECRET", "x")
    (tmp_path / "egress.sock").touch()
    done = subprocess.run(command(tmp_path, [], ["python3", "-I", "-c", PROBE]),
                          capture_output=True, text=True, timeout=20, check=True)
    seen = json.loads(done.stdout)
    assert seen.pop("processes") <= 3
    assert seen == {"interfaces": ["lo"], "direct": "OSError", "write": "OSError",
                    "home": False, "secret": False}


def test_fake_login_blocked_and_real_login_allowed(lab):
    fake = judge(run("http://northbank-secure.example/review", lab=lab, bait=True))
    real = judge(run("http://www.northbank.example/", lab=lab, bait=True))
    assert (fake.action, real.action) == ("block", "allow")


def test_nothing_is_left_behind(lab, tmp_path, monkeypatch):
    monkeypatch.setenv("TMPDIR", str(tmp_path))
    monkeypatch.setattr("tempfile.tempdir", None)
    run("http://swiftparcel.example/t", lab=lab)
    assert os.listdir(tmp_path) == []


def test_clicking_a_link_in_an_email_meets_the_gate(lab):
    key = b"k" * 32
    server = make_server(0, key, lab=lab, bait=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    gate = f"http://127.0.0.1:{server.server_port}"
    raw = b"Content-Type: text/plain\n\nListen: http://voicemail-portal.example/play"
    new, _ = mail.rewrite(raw, gate, key)
    link = next(w for w in new.decode().replace("=\n", "").replace("=3D", "=").split() if w.startswith(gate))
    with pytest.raises(urllib.error.HTTPError) as blocked:
        urllib.request.urlopen(link.replace("/open?", "/result?"), timeout=60)
    assert blocked.value.code == 403
    assert "voicemail_player.run" in blocked.value.read().decode()
    server.shutdown()
