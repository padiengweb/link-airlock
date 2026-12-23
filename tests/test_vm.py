"""Boot the virtual computer and act as an attacker who already controls it.

Needs scripts/build_vm.py to have been run. The probe replaces the first program
in the machine, so it has full administrator rights in there from the start.
"""
import hashlib
import json
import platform
import socket
import subprocess

import pytest

from airlock import vm
from airlock.egress import Egress
from airlock.sandbox import command

pytestmark = pytest.mark.skipif(not vm.available(), reason="needs the virtual computer image")

PROBE = """
import json, os, socket, subprocess
def do(*a): subprocess.run(["/bin/busybox", *a], check=True)
def attempt(f):
    try: f(); return "worked"
    except OSError: return "failed"
def write(path):
    with open(path, "r+b", buffering=0) as f: f.write(b"x" * 512)
def reach(host, port): return attempt(lambda: socket.create_connection((host, port), 3).close())
do("mount", "-t", "proc", "proc", "/proc"); do("mount", "-t", "sysfs", "sys", "/sys")
do("mount", "-t", "tmpfs", "tmpfs", "/tmp")
do("ip", "link", "set", "eth0", "up"); do("ip", "addr", "add", "10.0.2.15/24", "dev", "eth0")
do("ip", "route", "add", "default", "via", "10.0.2.2")
seen = {
    "root": os.getuid() == 0,
    "kernel": os.uname().release,
    "write system disk": attempt(lambda: write("/dev/vda")),
    "write job disk": attempt(lambda: write("/dev/vdb")),
    "reach main computer": reach("10.0.2.2", 22),
    "reach host service": reach("10.0.2.2", HOST_PORT),
    "reach internet directly": reach("1.1.1.1", 80),
    "reach filter": reach("10.0.2.100", 3128),
    "left from last time": os.path.exists("/tmp/mark"),
}
open("/tmp/mark", "w").close()
ports = "/sys/class/virtio-ports"
fd = os.open("/dev/" + os.listdir(ports)[0], os.O_WRONLY)
os.write(fd, json.dumps(seen).encode()); os.close(fd)
do("poweroff", "-f")
"""


def boot(work, host_port):
    work.mkdir()
    egress = Egress(work / "egress.sock")
    shared, inner = vm.prepare(work, {})
    script = PROBE.replace("HOST_PORT", str(host_port)).encode()
    (work / "job.img").write_bytes(script.ljust((len(script) // 512 + 1) * 512, b"\n"))
    inner = [a.replace("init=/init quiet panic=-1", "init=/usr/bin/python3 quiet panic=-1 -- -I /dev/vdb") for a in inner]
    done = subprocess.run(command(work, shared, inner), capture_output=True, timeout=110, stdin=subprocess.DEVNULL)
    egress.close()
    return json.loads(done.stdout)


def test_an_administrator_inside_cannot_reach_out(tmp_path):
    image = vm.image_folder() / "system.squashfs"
    before = hashlib.sha256(image.read_bytes()).digest()
    with socket.create_server(("127.0.0.1", 0)) as service:  # something to attack on the host
        port = service.getsockname()[1]
        for name in ("first", "second"):
            seen = boot(tmp_path / name, port)
            assert seen.pop("kernel") != platform.release()
            assert seen == {
                "root": True,
                "write system disk": "failed", "write job disk": "failed",
                "reach main computer": "failed", "reach host service": "failed",
                "reach internet directly": "failed", "reach filter": "worked",
                "left from last time": False,
            }
    assert hashlib.sha256(image.read_bytes()).digest() == before
