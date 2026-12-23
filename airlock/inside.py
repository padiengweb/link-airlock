"""Runs INSIDE the sandbox: opens one URL in Chrome and reports what happened.

It drives Chrome through its debugging pipe with the standard library only, and
prints one JSON object. It gives no verdict: that is decided outside, where the
page cannot interfere.
"""
import json
import os
import select
import socket
import subprocess
import sys
import threading
import time

BAIT_USER, BAIT_PASSWORD = "jordan.test@example.com", "not-a-real-password-7731"

LOOK = """(() => {
  const shown = e => e.offsetParent !== null || e.getClientRects().length > 0;
  const inputs = [...document.querySelectorAll('input,textarea')].filter(shown);
  const pw = inputs.find(e => e.type === 'password');
  const form = pw && pw.form;
  const text = document.body ? document.body.innerText : '';
  return {
    url: location.href, title: document.title, text: text.slice(0, 3000),
    password: !!pw,
    sends_to: form ? new URL(form.getAttribute('action') || '', location.href).href : null,
    asks_phrase: inputs.length > 0 && /(recovery|seed|secret) phrase/i.test(text),
    asks_card: inputs.some(e => /card.?number|cc-number/i.test([e.name, e.id, e.autocomplete, e.placeholder].join(' '))),
  };
})()"""

# Two steps, so a picture can be taken between them.
FILL = """(() => {
  const pw = [...document.querySelectorAll('input')].find(e => e.type === 'password');
  if (!pw) return false;
  const user = [...(pw.form || document).querySelectorAll('input')].find(e => ['text', 'email', 'tel'].includes(e.type));
  if (user) user.value = %s;
  pw.value = %s;
  return true;
})()""" % (json.dumps(BAIT_USER), json.dumps(BAIT_PASSWORD))

SUBMIT = """(() => {
  const pw = [...document.querySelectorAll('input')].find(e => e.type === 'password');
  const button = pw && (pw.form || document).querySelector('button, input[type=submit]');
  if (button) button.click(); else if (pw && pw.form) pw.form.requestSubmit();
})()"""


def relay(socket_path, port):
    """Carry Chrome's proxy traffic to the Unix socket, the only way out."""
    server = socket.create_server(("127.0.0.1", port))

    def one_way(source, target):
        try:
            while data := source.recv(65536):
                target.sendall(data)
        except OSError:
            pass
        for end in (source, target):
            try:
                end.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass

    def accept():
        while True:
            client, _ = server.accept()
            out = socket.socket(socket.AF_UNIX)
            out.connect(socket_path)
            threading.Thread(target=one_way, args=(client, out), daemon=True).start()
            threading.Thread(target=one_way, args=(out, client), daemon=True).start()

    threading.Thread(target=accept, daemon=True).start()


class Chrome:
    def __init__(self, binary, proxy, patience):
        self.patience = patience  # multiplies every time limit, for slow machines
        to_chrome, self._write = os.pipe()
        self._read, from_chrome = os.pipe()

        def wire():  # Chrome expects the pipe on descriptors 3 and 4
            a, b = os.dup(to_chrome), os.dup(from_chrome)
            os.dup2(a, 3)
            os.dup2(b, 4)

        flags = [
            "--headless=new", "--remote-debugging-pipe", "--user-data-dir=/tmp/profile",
            f"--proxy-server=http://{proxy}", "--proxy-bypass-list=<-loopback>",
            "--disable-extensions", "--disable-background-networking", "--disable-sync",
            "--disable-component-update", "--no-first-run", "--disable-gpu",
            "--disable-dev-shm-usage", "--window-size=1000,700",
        ]
        self.process = subprocess.Popen(
            [binary, *flags, "about:blank"], preexec_fn=wire, close_fds=False,
            stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        os.close(to_chrome)
        os.close(from_chrome)
        self._buffer, self._id, self.session, self.events = b"", 0, None, []

    def _next(self, timeout):
        while b"\0" not in self._buffer:
            if not select.select([self._read], [], [], max(0, timeout))[0]:
                return None
            data = os.read(self._read, 1 << 20)
            if not data:
                raise RuntimeError("the browser stopped")
            self._buffer += data
        message, _, self._buffer = self._buffer.partition(b"\0")
        return json.loads(message)

    def call(self, method, params=None, timeout=10):
        self._id += 1
        message = {"id": self._id, "method": method, "params": params or {}}
        if self.session:
            message["sessionId"] = self.session
        os.write(self._write, json.dumps(message).encode() + b"\0")
        end = time.time() + timeout * self.patience
        while time.time() < end:
            reply = self._next(end - time.time())
            if reply is None:
                break
            if reply.get("id") == message["id"]:
                return reply.get("result", {})
            self.events.append(reply)
        return {}

    def watch(self, seconds, until=None):
        end = time.time() + seconds
        while (left := end - time.time()) > 0:
            event = self._next(left)
            if event:
                self.events.append(event)
                if until and event.get("method") == until:
                    return

    def look(self):
        return self.call("Runtime.evaluate", {"expression": LOOK, "returnByValue": True}
                         ).get("result", {}).get("value") or {}


class Camera:
    """Takes pictures of the page as it changes."""

    def __init__(self, chrome):
        self.chrome, self.began, self.frames = chrome, time.time(), []

    def take(self, label, when=None):
        when = when or time.time()
        image = self.chrome.call("Page.captureScreenshot", {"format": "jpeg", "quality": 50}).get("data", "")
        if image and len(self.frames) < 16 and (not self.frames or image != self.frames[-1]["image"]):
            url = self.chrome.look().get("url", "")
            self.frames.append({"t": round(when - self.began, 1), "label": label, "url": url, "image": image})
        return image

    def draw(self, label, page=None, url=None):
        """Show our own page, or a file, and take its picture."""
        when = time.time()  # the picture shows how things were now, not once it is ready
        if url:
            self.chrome.call("Page.navigate", {"url": url})
        else:
            frame = self.chrome.call("Page.getFrameTree")["frameTree"]["frame"]["id"]
            self.chrome.call("Page.setDocumentContent", {"frameId": frame, "html": page})
        self.chrome.watch(0.4 * self.chrome.patience)
        self.take(label, when)


def inspect(url, watch, bait, binary, proxy=None, patience=1, detonate=False):
    if proxy is None:
        relay("/run/egress.sock", 3128)
        proxy = "127.0.0.1:3128"
    chrome = Chrome(binary, proxy, patience)
    chrome.call("Browser.setDownloadBehavior", {
        "behavior": "allow" if detonate else "deny", "downloadPath": "/tmp/downloads", "eventsEnabled": True})
    target = chrome.call("Target.createTarget", {"url": "about:blank"})["targetId"]
    chrome.session = chrome.call("Target.attachToTarget", {"targetId": target, "flatten": True})["sessionId"]
    version = chrome.call("Browser.getVersion").get("userAgent", "")
    chrome.call("Network.setUserAgentOverride", {"userAgent": version.replace("Headless", "")})
    for domain in ("Page", "Network", "Runtime"):
        chrome.call(domain + ".enable")
    chrome.call("Page.navigate", {"url": url}, timeout=15)
    camera = Camera(chrome)
    chrome.watch(watch / 4, until="Page.loadEventFired")
    camera.take("The page")  # early, before a page can switch to something else
    for _ in range(4):
        chrome.watch(watch / 4)
        shot = camera.take("The page")
    page = chrome.look()
    before = len(chrome.events)
    report = {"page": page, "screenshot": shot, "bait": None}

    if bait and page.get("password"):
        chrome.call("Runtime.evaluate", {"expression": FILL})
        camera.take("A made-up password is typed in")
        chrome.call("Runtime.evaluate", {"expression": SUBMIT})
        chrome.watch(2.5 * patience)
        camera.take("After signing in")
        after = chrome.look()
        posts = [e["params"]["request"]["url"] for e in chrome.events[before:]
                 if e.get("method") == "Network.requestWillBeSent"
                 and BAIT_PASSWORD in json.dumps(e["params"]["request"])]
        report["bait"] = {"sent_to": posts, "ended_at": after.get("url", ""),
                          "still_asks": bool(after.get("password"))}

    hops, downloads = [url], []
    for event in chrome.events[:before]:
        params = event.get("params", {})
        if event.get("method") == "Network.requestWillBeSent" and params.get("type") == "Document" \
                and params.get("frameId") == target:
            if params["request"]["url"] != hops[-1]:
                hops.append(params["request"]["url"])
        elif event.get("method") == "Browser.downloadWillBegin":
            downloads.append(params.get("suggestedFilename", ""))
    report.update(hops=hops, downloads=list(dict.fromkeys(downloads)))
    if detonate and downloads:
        files = [os.path.join("/tmp/downloads", n) for n in os.listdir("/tmp/downloads")]
        # Linux programs only. A Windows .exe would need a Windows virtual computer.
        if files and open(files[0], "rb").read(4).startswith((b"#!", b"\x7fELF")):
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            from detonate import detonate as open_file
            report["detonation"] = open_file(files[0], camera.draw, 12 * patience)
            offset = report["detonation"].pop("began") - camera.began
            for event in report["detonation"]["events"]:  # same clock as the pictures
                event["t"] = round(event["t"] + offset, 1)
    report["frames"] = camera.frames
    chrome.process.kill()
    return report


if __name__ == "__main__":
    job = json.loads(sys.argv[1])
    try:
        print(json.dumps(inspect(**job)))
    except Exception as error:  # reported outside, where it counts as "could not inspect"
        print(json.dumps({"error": f"{type(error).__name__}: {error}"}))
