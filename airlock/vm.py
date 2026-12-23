"""Open one link in a separate virtual computer that exists only for that link.

It has its own kernel and memory. Its system disk is read-only, everything it
writes stays in its own RAM, and switching it off erases that. The emulator runs
inside the bubblewrap sandbox too, so escaping the virtual computer would still
leave an attacker in a box with no network and no personal files.
"""
import json
import os
import shutil
from pathlib import Path

MEMORY_MB = 1536
PROXY = "10.0.2.100:3128"  # the only address the virtual computer can reach
CONNECT = """
import os, socket, sys, threading
s = socket.socket(socket.AF_UNIX); s.connect("/run/egress.sock")
def up():
    while data := os.read(0, 65536): s.sendall(data)
    s.shutdown(socket.SHUT_WR)
threading.Thread(target=up, daemon=True).start()
while data := s.recv(65536):
    while data: data = data[os.write(1, data):]
"""


def image_folder():
    return Path(os.environ.get("AIRLOCK_VM", Path.home() / ".cache/link-airlock"))


def has_kvm():
    return os.access("/dev/kvm", os.R_OK | os.W_OK)


def available():
    folder = image_folder()
    return bool(shutil.which("qemu-system-x86_64")) and all(
        (folder / name).exists() for name in ("vmlinuz", "system.squashfs"))


def prepare(work, job):
    """Write the job disk. Returns (extra files for the box, command to run in it)."""
    data = json.dumps({**job, "binary": "/opt/chrome/chrome", "proxy": PROXY}).encode()
    (work / "job.img").write_bytes(data.ljust((len(data) // 512 + 1) * 512, b"\0"))
    (work / "connect.py").write_text(CONNECT)
    folder = image_folder()
    shared = []
    for source, target in [(folder / "vmlinuz", "/run/vmlinuz"), (folder / "system.squashfs", "/run/system.squashfs"),
                           (work / "job.img", "/run/job.img"), (work / "connect.py", "/run/connect.py")]:
        shared += ["--ro-bind", str(source), target]
    if has_kvm():
        shared += ["--dev-bind", "/dev/kvm", "/dev/kvm"]
    fast = ["-accel", "kvm", "-cpu", "host"] if has_kvm() else ["-accel", "tcg,thread=multi", "-cpu", "max"]
    return shared, [
        "qemu-system-x86_64", "-nodefaults", "-no-user-config", "-display", "none", "-no-reboot", *fast,
        "-m", str(MEMORY_MB), "-smp", "2",
        "-kernel", "/run/vmlinuz", "-append", "root=/dev/vda ro init=/init quiet panic=-1",
        "-drive", "file=/run/system.squashfs,format=raw,if=virtio,readonly=on",
        "-drive", "file=/run/job.img,format=raw,if=virtio,readonly=on",
        "-netdev", "user,id=n,restrict=on,guestfwd=tcp:" + PROXY + "-cmd:python3 -I /run/connect.py",
        "-device", "virtio-net-pci,netdev=n,romfile=",
        "-device", "virtio-serial-pci", "-chardev", "file,id=report,path=/dev/stdout",
        "-device", "virtserialport,chardev=report,name=report",
    ]
