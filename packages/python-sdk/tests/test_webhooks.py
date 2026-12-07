import hashlib
import hmac
import time

import pytest

from certifieddata_agent_commerce import verify_webhook_signature

SECRET = "whsec_test"
BODY = '{"id":"evt_1","type":"payment_intent.succeeded"}'


def _sign(body: str, ts: int, secret: str = SECRET) -> str:
    mac = hmac.new(secret.encode(), f"{ts}.{body}".encode(), hashlib.sha256).hexdigest()
    return f"t={ts},v1={mac}"


def test_valid_signature_passes():
    ts = int(time.time())
    assert verify_webhook_signature(BODY, _sign(BODY, ts), str(ts), SECRET) is True


def test_tampered_body_fails():
    ts = int(time.time())
    assert verify_webhook_signature(BODY + " ", _sign(BODY, ts), str(ts), SECRET) is False


def test_wrong_secret_fails():
    ts = int(time.time())
    assert verify_webhook_signature(BODY, _sign(BODY, ts, "other"), str(ts), SECRET) is False


def test_stale_timestamp_fails():
    ts = int(time.time()) - 3600
    assert verify_webhook_signature(BODY, _sign(BODY, ts), str(ts), SECRET) is False


def test_bad_timestamp_header_raises():
    with pytest.raises(ValueError):
        verify_webhook_signature(BODY, "t=1,v1=abc", "not-a-number", SECRET)
