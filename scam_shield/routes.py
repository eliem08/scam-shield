"""Inbound routes for forward-to-check (see forward.py).

- POST /twilio/inbound: point your Twilio number's "A message comes in" webhook here. Every request must carry a
  valid X-Twilio-Signature (TWILIO_AUTH_TOKEN, https PUBLIC_URL); the verdict goes back in the TwiML reply.
- POST /email/inbound: point a Postmark inbound webhook here with the credentials in the URL
  (https://USER:PASSWORD@<host>/email/inbound); they must match INBOUND_EMAIL_USER and INBOUND_EMAIL_PASSWORD.
  The verdict is emailed back to the forwarder.

Without the secrets each route answers 503 and does nothing.
"""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import sys
from urllib.parse import parse_qs
from xml.sax.saxutils import escape

from .forward import DailyCap, allowed, send_reply, verdict_text

CAP = DailyCap()
MAX_BODY = 1_000_000


def _model():
    from .learn import Model, model_path

    return Model.load() if model_path().exists() else None


def twilio_signature(token: str, url: str, params: dict) -> str:
    data = url + "".join(k + v for k in sorted(params) for v in sorted(params[k]))
    return base64.b64encode(hmac.new(token.encode(), data.encode("utf-8"), hashlib.sha1).digest()).decode()


def twiml(text: str | None) -> bytes:
    inner = f"<Message>{escape(text)}</Message>" if text else ""
    return f'<?xml version="1.0" encoding="UTF-8"?><Response>{inner}</Response>'.encode()


def sms_inbound(handler, body: bytes):
    token = os.environ.get("TWILIO_AUTH_TOKEN", "")
    public = os.environ.get("PUBLIC_URL", "").rstrip("/")
    if not token or not public.startswith("https://"):
        return 503, "text/plain; charset=utf-8", b"Twilio webhooks need TWILIO_AUTH_TOKEN and an https PUBLIC_URL"
    params = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
    expected = twilio_signature(token, public + handler.path, params)
    if not hmac.compare_digest(expected.encode(), handler.headers.get("X-Twilio-Signature", "").encode()):
        return 403, "text/plain; charset=utf-8", b"bad or missing X-Twilio-Signature"
    frm, text = (params.get("From") or [""])[0], (params.get("Body") or [""])[0]
    if not allowed(frm) or not CAP.take(frm):
        return 200, "text/xml; charset=utf-8", twiml(None)  # no reply: not on the list, or over today's cap
    if not text.strip():
        return 200, "text/xml; charset=utf-8", twiml("Forward or paste the suspicious message here to check it.")
    return 200, "text/xml; charset=utf-8", twiml(verdict_text(text, model=_model(), limit=600))


def email_inbound(handler, body: bytes):
    user, pw = os.environ.get("INBOUND_EMAIL_USER", ""), os.environ.get("INBOUND_EMAIL_PASSWORD", "")
    if not user or not pw:
        return 503, "text/plain; charset=utf-8", b"set INBOUND_EMAIL_USER and INBOUND_EMAIL_PASSWORD"
    want = "Basic " + base64.b64encode(f"{user}:{pw}".encode()).decode()
    if not hmac.compare_digest(want.encode(), handler.headers.get("Authorization", "").encode()):
        return 401, "text/plain; charset=utf-8", b"bad or missing credentials"
    if len(body) > MAX_BODY:
        return 413, "text/plain; charset=utf-8", b"message too large"
    try:
        mail = json.loads(body)
        frm = str(mail.get("FromFull", {}).get("Email") or mail.get("From") or "")
        subject, text = str(mail.get("Subject", "")), str(mail.get("TextBody") or mail.get("HtmlBody") or "")
        headers = {
            str(h.get("Name", "")).lower(): str(h.get("Value", ""))
            for h in mail.get("Headers") or []
            if isinstance(h, dict)
        }
    except (ValueError, AttributeError, TypeError):
        return 400, "text/plain; charset=utf-8", b"expected Postmark inbound JSON"
    if headers.get("auto-submitted", "no").lower() != "no" or "@" not in frm:
        return 200, "text/plain; charset=utf-8", b"ignored: automatic message"
    if not allowed(frm) or not CAP.take(frm):
        return 200, "text/plain; charset=utf-8", b"ignored: sender not allowed or over today's cap"
    try:
        send_reply(frm, subject, verdict_text(f"{subject}\n{text}", model=_model()))
    except (OSError, ValueError) as e:
        sys.stderr.write(f"scam-shield: could not email the verdict: {e}\n")
        return 502, "text/plain; charset=utf-8", b"verdict not sent"
    return 200, "text/plain; charset=utf-8", b"verdict sent"


ROUTES = {"/twilio/inbound": sms_inbound, "/email/inbound": email_inbound}
