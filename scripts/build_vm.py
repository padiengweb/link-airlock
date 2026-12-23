"""Build the disposable computer's system image (Ubuntu or Debian host).

    python scripts/build_vm.py [folder]      default: ~/.cache/link-airlock

Produces a stock Ubuntu kernel and one compressed, read-only system image with
Chrome, Python and fonts copied from this computer, and nothing personal. Run it
again after updating Chrome.
"""
import os
import re
import shutil
import subprocess
import sys
import sysconfig
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
from airlock.sandbox import find_chrome  # noqa: E402
from airlock.vm import image_folder  # noqa: E402

INIT = """#!/bin/busybox sh
# First program in the virtual computer. Everything writable is in its own RAM.
export PATH=/bin
mount -t proc proc /proc
mount -t sysfs sys /sys
mkdir -p /dev/shm /dev/pts
mount -t tmpfs -o mode=1777 tmpfs /tmp
mount -t tmpfs -o mode=1777 tmpfs /dev/shm
mount -t devpts devpts /dev/pts
echo 0 > /proc/sys/kernel/apparmor_restrict_unprivileged_userns 2>/dev/null
ip link set lo up
ip link set eth0 up
ip addr add 10.0.2.15/24 dev eth0
/usr/bin/python3 -I /guest.py
poweroff -f
"""


def output(*args):
    return subprocess.run(args, capture_output=True, text=True, check=True).stdout


def copy_file(source, tree):
    """Copy a file to the same path in the image, following links."""
    target = tree / str(source).lstrip("/")
    if not target.exists():
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(os.path.realpath(source), target)


def libraries(path):
    found = subprocess.run(["ldd", str(path)], capture_output=True, text=True).stdout
    return re.findall(r"(/\S+)", re.sub(r"^\S+:$", "", found, flags=re.M))


def main():
    target = Path(sys.argv[1]) if len(sys.argv) > 1 else image_folder()
    target.mkdir(parents=True, exist_ok=True)
    chrome = Path(find_chrome())
    python = Path(os.path.realpath(sys.executable))
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        tree = work / "tree"
        for name in ("bin", "dev", "proc", "sys", "tmp", "run", "etc", "opt", "usr/bin"):
            (tree / name).mkdir(parents=True, exist_ok=True)

        # A stock kernel and a static busybox, from the distribution's own packages.
        depends = output("apt-cache", "depends", "linux-image-virtual")
        kernel = re.search(r"Depends: (linux-image-\d\S+)", depends)[1]
        subprocess.run(["apt-get", "download", kernel, "busybox-static"], cwd=work, check=True,
                       stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for deb in work.glob("*.deb"):
            subprocess.run(["dpkg-deb", "-x", deb, work / "debs"], check=True)
        shutil.copy(next((work / "debs/boot").glob("vmlinuz-*")), target / "vmlinuz")
        busybox = next(p for p in (work / "debs").rglob("busybox") if p.is_file() and os.access(p, os.X_OK))
        shutil.copy(busybox, tree / "bin/busybox")
        for name in ("sh", "mount", "mkdir", "ip", "poweroff"):
            (tree / "bin" / name).symlink_to("busybox")

        # Chrome, Python and what they need.
        shutil.copytree(chrome.parent, tree / "opt/chrome", symlinks=False)
        copy_file(python, tree)
        copy_file("/usr/bin/strace", tree)
        if str(python) != "/usr/bin/python3":
            (tree / "usr/bin/python3").symlink_to(python)
        stdlib = Path(sysconfig.get_path("stdlib"))
        shutil.copytree(stdlib, tree / str(stdlib).lstrip("/"), dirs_exist_ok=True,
                        ignore=shutil.ignore_patterns("site-packages", "dist-packages", "test", "__pycache__", "config-*"))
        programs = [chrome, python, "/usr/bin/strace", *stdlib.glob("lib-dynload/*.so")]
        needed = {lib for program in programs for lib in libraries(program)}
        folder_of_nss = next((Path(n).parent for n in needed if "libnss3" in n), None)
        if folder_of_nss:  # Chrome loads these by name, so ldd does not list them
            for pattern in ("libsoftokn3*", "libfreebl*", "libnssckbi*"):
                needed |= {str(p) for p in [*folder_of_nss.glob(pattern), *folder_of_nss.glob("nss/" + pattern)]}
        needed |= {lib for n in list(needed) for lib in libraries(n)}
        for lib in needed:
            copy_file(lib, tree)
        for path in ("/etc/fonts", "/usr/share/fonts", "/usr/share/fontconfig", "/etc/ssl/certs"):
            if Path(path).exists():
                shutil.copytree(path, tree / path.lstrip("/"), dirs_exist_ok=True, ignore_dangling_symlinks=True)

        (tree / "etc/passwd").write_text("root:x:0:0::/:/bin/sh\nvisitor:x:1000:1000::/tmp:/bin/sh\n")
        (tree / "etc/group").write_text("root:x:0:\nvisitor:x:1000:\n")
        (tree / "init").write_text(INIT)
        (tree / "init").chmod(0o755)
        for name in ("guest.py", "inside.py", "detonate.py"):
            shutil.copy(ROOT / "airlock" / name, tree / name)
        image = target / "system.squashfs"
        image.unlink(missing_ok=True)
        subprocess.run(["mksquashfs", tree, image, "-all-root", "-noappend", "-comp", "zstd",
                        "-Xcompression-level", "3", "-quiet", "-no-progress"], check=True)
    print(f"{image}: {image.stat().st_size // 1_000_000} MB")


if __name__ == "__main__":
    main()
