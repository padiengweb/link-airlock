"""Fast tests of the malware watching code and of the harmless stand-ins."""
import subprocess
import sys

import pytest

from airlock.detonate import understand
from airlock.verdict import judge
from lab.samples import RANSOM, SPY

LOG = """\
12 100.000000 execve("/tmp/downloads/x.run", ["/tmp/downloads/x.run"], 0x7ffd /* 2 vars */) = 0
12 100.100000 openat(AT_FDCWD, "/usr/lib/libc.so.6", O_RDONLY|O_CLOEXEC) = 3
12 101.000000 openat(AT_FDCWD, "/tmp/home/Documents/payroll.xlsx", O_RDONLY|O_CLOEXEC) = 3
12 101.100000 openat(AT_FDCWD, "/tmp/home/Documents/payroll.xlsx.locked", O_WRONLY|O_CREAT|O_TRUNC, 0666) = 3
12 101.200000 unlink("/tmp/home/Documents/payroll.xlsx") = 0
12 102.000000 openat(AT_FDCWD, "/usr/bin/updater", O_WRONLY|O_CREAT|O_TRUNC, 0666) = -1 EROFS (Read-only file system)
12 103.000000 connect(3, {sa_family=AF_INET, sin_port=htons(445), sin_addr=inet_addr("10.0.2.2")}, 16) = -1 EINPROGRESS (Operation now in progress)
12 104.000000 connect(4, {sa_family=AF_INET, sin_port=htons(80), sin_addr=inet_addr("10.0.2.100")}, 16) = 0
12 104.100000 sendto(4, "hi", 2, 0, NULL, 0) = 2
"""


def test_the_trace_becomes_plain_events():
    events = understand(LOG, 100.0, "/tmp/downloads/x.run")
    assert [(e["t"], e["kind"], e["target"].split("/")[-1], e["stopped"]) for e in events] == [
        (0.0, "run", "x.run", False),
        (1.0, "read", "payroll.xlsx", False),
        (1.1, "write", "payroll.xlsx.locked", False),
        (1.2, "delete", "payroll.xlsx", False),
        (2.0, "write", "updater", True),
        (3.0, "connect", "10.0.2.2:445", True),
        (4.0, "connect", "10.0.2.100:80", False),
    ]


def test_destroying_decoys_blocks_the_link():
    ran = {"events": [], "decoys": 6, "damaged": ["a", "b"]}
    page = {"url": "http://shop.example/", "password": False}
    report = {"page": page, "downloads": ["tool.bin"], "network": [], "bait": None, "detonation": ran}
    assert judge(report).action == "block"


@pytest.mark.parametrize("sample", [RANSOM, SPY])
def test_stand_ins_refuse_to_run_anywhere_else(sample, tmp_path):
    documents = tmp_path / "Documents"
    documents.mkdir()
    mine = documents / "mine.txt"
    mine.write_text("DECOY but on a real computer")
    program = tmp_path / "sample"
    program.write_text(sample)
    done = subprocess.run([sys.executable, program], env={"HOME": str(tmp_path)}, capture_output=True, text=True)
    assert done.returncode != 0 and "only inside" in done.stderr
    assert sorted(p.name for p in tmp_path.rglob("*")) == ["Documents", "mine.txt", "sample"]
    assert mine.read_text().startswith("DECOY")
