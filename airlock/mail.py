"""Rewrite an email so every web link goes through the gate."""
import base64
import hashlib
import hmac
import html
import re
from email import message_from_bytes, policy

HREF = re.compile(r"""(<a\b[^>]*?\bhref\s*=\s*)(["'])(https?://.*?)\2""", re.I | re.S)
PLAIN = re.compile(r"https?://[^\s<>\"')\]]+", re.I)


def sign(url, key):
    return hmac.new(key, url.encode(), hashlib.sha256).hexdigest()[:32]


def wrap(url, gate, key):
    """The signature stops others from using the gate to open links of their own."""
    token = base64.urlsafe_b64encode(url.encode()).decode()
    return f"{gate}/open?u={token}&s={sign(url, key)}"


def unwrap(token, signature, key):
    try:
        url = base64.urlsafe_b64decode(token.encode()).decode()
    except ValueError:
        return None
    return url if hmac.compare_digest(sign(url, key).encode(), signature.encode()) else None


def rewrite(raw, gate, key):
    """Return (new email bytes, list of original links)."""
    msg = message_from_bytes(raw, policy=policy.default)
    found = []

    def protect(url):
        found.append(url)
        return wrap(url, gate, key)

    for part in msg.walk():
        kind = part.get_content_type()
        if part.is_multipart() or part.get_filename() or kind not in ("text/plain", "text/html"):
            continue
        text = part.get_content()
        if kind == "text/html":
            text = HREF.sub(lambda m: m[1] + m[2] + html.escape(protect(html.unescape(m[3]))) + m[2], text)
        else:
            text = PLAIN.sub(lambda m: protect(m[0].rstrip(".,;")) + m[0][len(m[0].rstrip(".,;")):], text)
        part.set_content(text, subtype=kind.split("/")[1])
    return msg.as_bytes(), found
