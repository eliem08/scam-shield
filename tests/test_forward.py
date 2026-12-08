"""Forward-to-check: the verdict comes back by text (Twilio) or email (Postmark inbound). No network."""

import base64
import json
import os
import pathlib
import tempfile
import threading
import unittest
import urllib.error
import urllib.parse
import urllib.request
from unittest import mock

from scam_shield import routes
from scam_shield.forward import DailyCap, allowed, original_sender, send_reply, verdict_text

SCAM = (
    "URGENT: your account is suspended. Verify now at http://paypa1-secure.com/login or it will be closed today. "
    "Send gift cards to keep it open."
)
FORWARDED = "---------- Forwarded message ---------\nFrom: PayPal <service@paypa1.com>\nSubject: hi\n\n" + SCAM
ENV = {
    "TWILIO_AUTH_TOKEN": "tok",
    "PUBLIC_URL": "https://shield.example.com",
    "INBOUND_EMAIL_USER": "pm",
    "INBOUND_EMAIL_PASSWORD": "secret",
    "SMTP_HOST": "smtp.example.com",
    "SMTP_FROM": "shield@example.com",
}


class FakeSMTP:
    sent = []  # noqa: RUF012

    def __init__(self, host, port, timeout):
        pass

    def __enter__(self):
        return self

    def __exit__(self, *a):
        return False

    def starttls(self):
        pass

    def login(self, u, p):
        pass

    def send_message(self, msg):
        FakeSMTP.sent.append(msg)


class LogicTests(unittest.TestCase):
    def test_verdict_and_forwarded_sender(self):
        self.assertEqual(original_sender(FORWARDED), "service@paypa1.com")
        out = verdict_text(FORWARDED, limit=600)
        self.assertTrue(out.startswith("scam-shield: LIKELY SCAM"), out)
        self.assertLessEqual(len(out), 600)
        self.assertIn("No scam signs found", verdict_text("See you at dinner at 7?"))

    def test_allow_list_and_daily_cap(self):
        env = {"SCAM_SHIELD_ALLOWED_SENDERS": "mum@example.com, @family.example, +1 (555) 010-2000"}
        self.assertTrue(allowed("Mum@Example.com", env))
        self.assertTrue(allowed("kid@family.example", env))
        self.assertTrue(allowed("+15550102000", env))
        self.assertFalse(allowed("stranger@evil.example", env))
        self.assertTrue(allowed("anyone@x.example", {}))
        cap = DailyCap()
        env = {"SCAM_SHIELD_DAILY_REPLIES": "2"}
        self.assertEqual([cap.take("a", env, now=0) for _ in range(3)], [True, True, False])
        self.assertTrue(cap.take("a", env, now=86401))

    def test_reply_is_marked_automatic(self):
        FakeSMTP.sent = []
        send_reply("mum@example.com", "Fwd: suspended", "verdict", env=ENV, smtp=FakeSMTP)
        msg = FakeSMTP.sent[0]
        self.assertEqual(
            (msg["To"], msg["Subject"], msg["Auto-Submitted"]),
            ("mum@example.com", "Re: Fwd: suspended", "auto-replied"),
        )


class RouteTests(unittest.TestCase):
    def setUp(self):
        from scam_shield.web import make_server

        self.tmp = tempfile.TemporaryDirectory()
        self.env = mock.patch.dict(os.environ, {**ENV, "SCAM_SHIELD_HOME": self.tmp.name})
        self.env.start()
        routes.CAP = DailyCap()
        FakeSMTP.sent = []
        self.smtp = mock.patch("scam_shield.forward.smtplib.SMTP", FakeSMTP)
        self.smtp.start()
        self.srv = make_server("127.0.0.1", 0, pathlib.Path(self.tmp.name), "sk_x")
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f"http://127.0.0.1:{self.srv.server_address[1]}"

    def tearDown(self):
        self.srv.shutdown()
        self.srv.server_close()
        self.smtp.stop()
        self.env.stop()
        self.tmp.cleanup()

    def post(self, path, body, headers):
        req = urllib.request.Request(self.base + path, data=body, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, r.read().decode()
        except urllib.error.HTTPError as e:
            with e:
                return e.code, e.read().decode()

    def sms(self, form, sign=True):
        params = {k: [v] for k, v in form.items()}
        sig = routes.twilio_signature("tok", "https://shield.example.com/twilio/inbound", params) if sign else ""
        return self.post(
            "/twilio/inbound",
            urllib.parse.urlencode(form).encode(),
            {"X-Twilio-Signature": sig, "Content-Type": "application/x-www-form-urlencoded"},
        )

    def email(self, mail, auth="pm:secret"):
        return self.post(
            "/email/inbound",
            json.dumps(mail).encode(),
            {"Authorization": "Basic " + base64.b64encode(auth.encode()).decode(), "Content-Type": "application/json"},
        )

    def test_text_gets_a_verdict_reply(self):
        code, xml = self.sms({"From": "+15550102000", "Body": SCAM})
        self.assertEqual(code, 200)
        self.assertIn("<Message>scam-shield: SUSPICIOUS (risk 45/100). Why: gift cards; urgent.", xml)
        self.assertEqual(self.sms({"From": "+15550102000", "Body": SCAM}, sign=False)[0], 403)

    def test_email_gets_a_verdict_email(self):
        mail = {"FromFull": {"Email": "mum@example.com"}, "Subject": "Fwd: account", "TextBody": FORWARDED}
        self.assertEqual(self.email(mail), (200, "verdict sent"))
        sent = FakeSMTP.sent[0]
        self.assertEqual(sent["To"], "mum@example.com")
        self.assertIn("LIKELY SCAM", sent.get_content())
        self.assertIn("paypa1.com", sent.get_content())
        self.assertEqual(self.email(mail, auth="pm:wrong")[0], 401)
        auto = {**mail, "Headers": [{"Name": "Auto-Submitted", "Value": "auto-replied"}]}
        self.assertEqual(self.email(auto), (200, "ignored: automatic message"))
        self.assertEqual(self.email([1, 2])[0], 400)
        self.assertEqual(len(FakeSMTP.sent), 1)

    def test_not_on_the_list_gets_nothing(self):
        with mock.patch.dict(os.environ, {"SCAM_SHIELD_ALLOWED_SENDERS": "@family.example"}):
            mail = {"From": "victim@else.example", "Subject": "x", "TextBody": SCAM}
            self.assertEqual(self.email(mail)[1], "ignored: sender not allowed or over today's cap")
            _, xml = self.sms({"From": "+15559999999", "Body": SCAM})
            self.assertNotIn("<Message>", xml)
        self.assertEqual(FakeSMTP.sent, [])

    def test_without_secrets_routes_are_off(self):
        with mock.patch.dict(os.environ, {"TWILIO_AUTH_TOKEN": "", "INBOUND_EMAIL_PASSWORD": ""}):
            self.assertEqual(self.sms({"From": "+1", "Body": "x"})[0], 503)
            self.assertEqual(self.email({"From": "a@b.example"})[0], 503)


if __name__ == "__main__":
    unittest.main()
