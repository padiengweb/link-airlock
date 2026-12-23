# Link Airlock: open phishing links on a disposable computer first

AI makes convincing phishing emails and copied login pages cheap to produce, so reading an email carefully is no longer enough. Link Airlock acts at the click. Links in an email are rewritten to pass through a gate, which opens each one on a **separate virtual computer that exists only for that link**. It watches what the page **does**, erases the virtual computer, and then blocks the link, warns, or lets the reader continue.

```
email arrives -> links rewritten -> reader clicks -> gate -> virtual computer opens the link -> block / warn / allow
                                                              |
                                                              +-> filter -> internet (internal addresses refused)
```

Open `docs/index.html` to **watch recorded attacks run**: files being locked, a ransom message, a fake login taking a made-up password. No setup is needed.

## What it watches for

- Redirects, including pages that switch to something else after a delay
- Login pages that use a known brand's name on the wrong site
- **Pages that accept a made-up password.** The sandbox types one in: a fake page cannot tell it is wrong, and a real one rejects it
- Passwords sent to a different site, requests for wallet recovery phrases, and surprise downloads
- Pages that probe the internal network
- **What a downloaded program does when it is opened** (virtual machine only, see below)

If a link cannot be checked, the answer is "warn", never "allow".

## How the page is contained

Each link gets a new virtual machine with its own memory and its own Linux kernel. It has no writable disk: the system image is read-only, and anything a page writes stays in the machine's memory until it is switched off and erased.

| Risk | Control |
|---|---|
| Reading files or secrets | They are not in the virtual machine. Its image holds only Chrome, Python, fonts and a kernel |
| Malware saving itself | No writable disk. The next link starts from the same untouched image |
| Reaching this computer or the internal network | The machine can reach one address: a filter that refuses private addresses and every port except 80 and 443 |
| A site that changes its address after the check | The filter resolves the name once and connects to that address |
| Breaking out of the virtual machine | The emulator itself runs in a [bubblewrap](https://github.com/containers/bubblewrap) box with no network and no personal files |
| Using up the computer | Memory is capped at 1.5 GB, and the machine is stopped at a time limit |
| Someone else using the gate | Every gate link is signed |

`tests/test_vm.py` starts with **full administrator rights inside** the virtual machine and tries to write to its disks, reach the host, reach the internet directly and find traces of the previous run. Each attempt fails.

**This is not unbreakable.** Flaws in QEMU, KVM or the processor could let an attacker out. They are rare and the second box limits the damage, but the risk is not zero.

**The lighter option.** `--isolation box` uses only the bubblewrap box, which shares this computer's kernel. It is weaker but needs no virtual machine. The default, `auto`, uses the virtual machine when it is set up and the computer has hardware support (KVM), and the box otherwise.

## Watching malware run

If a link downloads a program, the virtual machine opens it next to six decoy documents and records it with `strace`, a standard Linux tool that logs what a program asks the system to do. The record therefore does not rely on what the program says about itself. Destroying decoys, hunting for saved logins, copying itself to start-up and connecting to other computers all count against the link.

The two samples in `lab/samples.py` are **harmless stand-ins, not real malware**. They have no encryption, exploit or spreading code, change only decoy files, and stop at once anywhere except in the virtual machine.

- **Ransomware stand-in:** locked 6 of 6 decoys and left a ransom message. Its attempts to change a system file, reach the main computer and call an outside server failed.
- **Spyware stand-in:** read the decoy logins and copied itself to start-up. Its attempts to reach four other addresses failed.

The same six documents on the main computer were fingerprinted before and after each run and did not change.

Limits: only Linux programs can run, so a Windows `.exe` is blocked for its file type but not opened. Real malware may also notice it is in a virtual machine and do nothing.

## Results

16 harmless practice links, served locally with fictional names (`lab/site.py`):

| | Blocked | Allowed |
|---|---|---|
| Phishing (9) | 8 | 1 |
| Legitimate (7) | 0 | 7 |

The virtual machine and the lighter box gave the same 16 answers. In the box, a check took about 5 to 8 seconds. In the virtual machine it took 54 to 85 seconds, because the computer used for these runs had no KVM and QEMU had to emulate a processor in software. **The faster KVM mode is written but has not been tested yet.**

The practice sites and the rules were written together, so this shows how the tool behaves; it is **not** a detection rate for real phishing. It has not yet been run on live websites.

**The one that got through** shows a harmless shop until a mouse moves, then switches to a fake login. Real attackers use tricks like this to hide from scanners. Simulating a person would catch this one, but attackers would look for another sign. It is why a link check should sit beside passkeys, which do not work on a fake site.

A site can also behave well during the check and change before the reader continues.

## Run it

Linux (or WSL 2 on Windows) with Python 3.10+, Google Chrome or Chromium, and bubblewrap (`sudo apt install bubblewrap`). There are no Python packages to install. The virtual machine also needs an Ubuntu or Debian system and one setup step:

```
sudo apt install qemu-system-x86 squashfs-tools strace
python scripts/build_vm.py                                   # about 300 MB, saved in ~/.cache/link-airlock
```

```
python -m airlock lab                                        # practice inbox at http://127.0.0.1:8080
python -m airlock check --lab http://northbank-secure.example/review
python -m airlock check https://example.com                  # a real link

export AIRLOCK_KEY=$(openssl rand -hex 32)
python -m airlock serve                                      # the gate for real links
python -m airlock rewrite message.eml protected.eml          # send an email's links through it
```

For real links the made-up password is off unless you add `--bait` to `check`, because it submits a form on someone else's site. Set `AIRLOCK_CHROME` if Chrome is in an unusual place.

```
pip install -r requirements-dev.txt && python -m pytest      # 28 tests
python scripts/run_lab.py vm && python scripts/build_page.py # record new runs and rebuild the demo
```

## Code

| File | Job |
|---|---|
| `airlock/mail.py` | Rewrites and signs links |
| `airlock/gate.py` | Catches the click and shows the result |
| `airlock/sandbox.py` | Creates the isolated browser, collects its report and destroys it |
| `airlock/vm.py`, `airlock/guest.py` | The virtual machine, and the first program in it |
| `airlock/inside.py` | Runs inside: drives Chrome and records what happens |
| `airlock/detonate.py` | Opens a downloaded program among decoys and records what it does |
| `airlock/egress.py` | The filter between the isolated browser and the internet |
| `airlock/verdict.py` | Turns the record into block, warn or allow |
