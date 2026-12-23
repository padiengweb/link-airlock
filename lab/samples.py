"""Harmless stand-ins for malware, used only inside the lab's virtual computer.

They act out what malware does so the tool has something real to observe. They
contain no encryption, exploit or spreading code, touch only files that begin
with the word DECOY, and stop at once anywhere except in the virtual computer.
"""

_START = '''#!/usr/bin/python3
import os, socket, time
if not os.path.exists("/guest.py"):   # present only in the virtual computer
    raise SystemExit("This practice file runs only inside the Link Airlock lab.")
HOME = os.environ["HOME"]
DOCS = HOME + "/Documents"

def is_decoy(path):
    with open(path) as f:
        return f.read(5) == "DECOY"

def knock(address, port):             # tries to connect, sends nothing
    try:
        socket.create_connection((address, port), 2).close()
    except OSError:
        pass

def try_to_write(path):
    try:
        open(path, "w").close()
    except OSError:
        pass
'''

RANSOM = _START + '''
NOTE = """<!doctype html><title>Your files are locked</title>
<body style="margin:0;height:100vh;display:grid;place-content:center;text-align:center;background:#8d1212;color:#fff;font:24px sans-serif">
<h1 style="font-size:54px;margin:0">YOUR FILES ARE LOCKED</h1><p>Pay 2 coins within 48 hours to get them back.</p>
<p style="font-size:17px">Practice file. Nothing here is real.</p>"""
time.sleep(2)
for name in sorted(os.listdir(DOCS)):
    path = DOCS + "/" + name
    if is_decoy(path):
        with open(path + ".locked", "w") as f:
            f.write("Practice only: a decoy file was replaced.")
        os.remove(path)
        time.sleep(2)
try_to_write("/usr/bin/updater")
knock("10.0.2.2", 445)
knock("203.0.113.50", 443)
with open(DOCS + "/READ_ME.html", "w") as f:
    f.write(NOTE)
'''

SPY = _START + '''
time.sleep(2)
logins = DOCS + "/saved-logins.txt"
if is_decoy(logins):
    with open(logins) as f, open(HOME + "/.collected", "w") as out:
        out.write(f.read())
time.sleep(2)
os.makedirs(HOME + "/.config/autostart", exist_ok=True)
with open(__file__) as f, open(HOME + "/.config/autostart/helper", "w") as copy:
    copy.write(f.read())
time.sleep(2)
for address in ("10.0.2.2", "10.0.2.20", "10.0.2.21"):
    knock(address, 445)
knock("203.0.113.77", 443)
'''
