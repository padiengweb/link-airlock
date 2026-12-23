"""Runs in the virtual computer at startup: read the job, open the link, report."""
import os
import subprocess

with open("/dev/vdb", "rb") as disk:  # the job, on its own tiny read-only disk
    job = disk.read().rstrip(b"\0").decode()

# Report through a one-way serial port. Chrome and its driver are not root.
ports = "/sys/class/virtio-ports"
name = next(p for p in os.listdir(ports) if open(f"{ports}/{p}/name").read().strip() == "report")
with open(os.open(f"/dev/{name}", os.O_WRONLY), "wb", buffering=0) as port:
    subprocess.run(["/usr/bin/python3", "-I", "/inside.py", job], stdout=port,
                   user=1000, group=1000, extra_groups=[], cwd="/tmp",
                   env={"HOME": "/tmp", "PATH": "/usr/bin:/bin"})
