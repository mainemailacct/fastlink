import time
from types import SimpleNamespace

import pytest
from werkzeug.datastructures import Headers
from werkzeug.wrappers import Response

import config
import core.security as security

SLUG = "default"


def make_req(cookies):
    return SimpleNamespace(cookies=cookies, headers=Headers(), is_secure=False)


def grant_token(ip, slug=SLUG):
    req = make_req({})
    resp = Response("ok")
    security.grant(resp, req, ip, slug)
    header = resp.headers.get("Set-Cookie")
    return header.split(";", 1)[0].split("=", 1)


def test_grant_has_pass_roundtrip():
    name, token = grant_token("203.0.113.7")
    assert security.has_pass(make_req({name: token}), "203.0.113.7", SLUG) is True


def test_wrong_slug_rejected():
    name, token = grant_token("203.0.113.7")
    assert security.has_pass(make_req({name: token}), "203.0.113.7", "payroll") is False


def test_wrong_ip24_rejected_when_bound(monkeypatch):
    monkeypatch.setattr(config, "BIND_COOKIE_IP24", True)
    name, token = grant_token("203.0.113.7")
    assert security.has_pass(make_req({name: token}), "203.0.113.99", SLUG) is True
    assert security.has_pass(make_req({name: token}), "203.0.114.7", SLUG) is False


def test_other_ip24_allowed_when_unbound(monkeypatch):
    monkeypatch.setattr(config, "BIND_COOKIE_IP24", True)
    name, token = grant_token("203.0.113.7")
    monkeypatch.setattr(config, "BIND_COOKIE_IP24", False)
    assert security.has_pass(make_req({name: token}), "198.51.100.4", SLUG) is True


def test_expiry(monkeypatch):
    name, token = grant_token("203.0.113.7")
    monkeypatch.setattr(config, "COOKIE_MAX_AGE", 0)
    time.sleep(1.2)
    assert security.has_pass(make_req({name: token}), "203.0.113.7", SLUG) is False


def test_tampered_token_rejected():
    name, token = grant_token("203.0.113.7")
    tampered = ("B" if token[10] != "B" else "C") + token[11:]
    assert security.has_pass(make_req({name: tampered}), "203.0.113.7", SLUG) is False


def test_missing_cookie():
    assert security.has_pass(make_req({}), "203.0.113.7", SLUG) is False


def test_cookie_attributes():
    resp = Response("ok")
    security.grant(resp, make_req({}), "203.0.113.7", SLUG)
    header = resp.headers["Set-Cookie"].lower()
    assert "httponly" in header
    assert "samesite=lax" in header
    assert "path=/" in header


def test_secure_flag_auto_over_plain_http():
    resp = Response("ok")
    security.grant(resp, make_req({}), "203.0.113.7", SLUG)
    assert "secure" not in resp.headers["Set-Cookie"].lower()


def test_secure_flag_auto_behind_https_proxy(monkeypatch):
    monkeypatch.setattr(config, "TRUST_PROXY", True)
    req = SimpleNamespace(cookies={}, headers=Headers({"X-Forwarded-Proto": "https"}),
                          is_secure=False)
    resp = Response("ok")
    security.grant(resp, req, "203.0.113.7", SLUG)
    assert "secure" in resp.headers["Set-Cookie"].lower()


def test_secure_flag_forced(monkeypatch):
    monkeypatch.setattr(config, "COOKIE_SECURE", "1")
    resp = Response("ok")
    security.grant(resp, make_req({}), "203.0.113.7", SLUG)
    assert "secure" in resp.headers["Set-Cookie"].lower()
