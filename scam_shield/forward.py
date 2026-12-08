"""Forward-to-check: forward a suspicious text or email to scam-shield and get the verdict back.

- **Text:** forward the message to your scam-shield Twilio number; the verdict comes back as a reply text.
- **Email:** forward the email to your inbound address (Postmark inbound JSON webhook); the verdict comes back by
  email through your mail account (SMTP_HOST, SMTP_PORT, SMTP_USER, SMTP_PASSWORD, SMTP_FROM).

An email's From can be forged, so a reply could land on someone who never wrote. SCAM_SHIELD_ALLOWED_SENDERS
(comma-separated addresses, @domains or phone numbers) limits who gets answers; every sender is also capped at
SCAM_SHIELD_DAILY_REPLIES (default 20) a day. Nothing forwarded is stored.
"""

from __future__ import annotations

import os
import re
import smtplib
import threading
import time
from email.message import EmailMessage

from .core import analyze

FWD_FROM = re.compile(r"^\s*>?\s*(?:From|De|Von|Van)\s*:\s*(.+)$", re.I | re.M)
ADDR = re.compile(r"[\w.+-]+@[\w-]+(?:\.[\w-]+)+")


def original_sender(text: str) -> str | None:
    """The address on the first `From:` line of a forwarded block, if there is one."""
    m = FWD_FROM.search(text or "")
    if m:
        a = ADDR.search(m.group(1))
        if a:
            return a.group(0)
    return None


def verdict_text(text: str, sender: str | None = None, model=None, limit: int = 0) -> str:
    v = analyze(text, sender or original_sender(text), model)
    head = {"likely scam": "LIKELY SCAM", "suspicious": "SUSPICIOUS", "safe": "No scam signs found"}[v.label]
    parts = [f"scam-shield: {head} (risk {v.score}/100)."]
    if v.signals:
        parts.append("Why: " + "; ".join(s.evidence for s in v.signals[:3]) + ".")
    parts += v.advice[:2]
    if v.label == "safe":
        parts.append("Still unsure? Call the person or company on a number you already have.")
    out = " ".join(parts)
    return out if not limit or len(out) <= limit else out[: limit - 1].rstrip() + "…"


def _digits(s: str) -> str:
    return re.sub(r"\D", "", s or "")


def allowed(sender: str, env=None) -> bool:
    raw = (env if env is not None else os.environ).get("SCAM_SHIELD_ALLOWED_SENDERS", "").strip()
    if not raw:
        return True
    s = (sender or "").strip().lower()
    for item in (x.strip().lower() for x in raw.split(",") if x.strip()):
        if item.startswith("@") and s.endswith(item):
            return True
        if "@" in item and s == item:
            return True
        if "@" not in item and _digits(item) and _digits(item) == _digits(s):
            return True
    return False


class DailyCap:
    def __init__(self):
        self._seen: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def take(self, sender: str, env=None, now: float | None = None) -> bool:
        cap = int((env if env is not None else os.environ).get("SCAM_SHIELD_DAILY_REPLIES", "20"))
        now = time.time() if now is None else now
        key = (sender or "").strip().lower()
        with self._lock:
            hits = [t for t in self._seen.get(key, []) if now - t < 86400]
            if len(hits) >= cap:
                self._seen[key] = hits
                return False
            hits.append(now)
            self._seen[key] = hits
            return True


def send_reply(to: str, subject: str, body: str, env=None, smtp=None) -> None:
    env = os.environ if env is None else env
    host = env.get("SMTP_HOST", "")
    if not host:
        raise ValueError("set SMTP_HOST (and SMTP_USER, SMTP_PASSWORD, SMTP_FROM) to answer forwarded emails")
    msg = EmailMessage()
    msg["From"] = env.get("SMTP_FROM") or env.get("SMTP_USER", "")
    msg["To"] = to
    msg["Subject"] = "Re: " + (subject or "your forwarded message")[:150]
    msg["Auto-Submitted"] = "auto-replied"  # stops mail loops with other auto-responders
    msg.set_content(body)
    with (smtp or smtplib.SMTP)(host, int(env.get("SMTP_PORT", "587")), timeout=30) as s:
        s.starttls()
        if env.get("SMTP_USER"):
            s.login(env["SMTP_USER"], env.get("SMTP_PASSWORD", ""))
        s.send_message(msg)
