from types import SimpleNamespace

import pytest
from werkzeug.datastructures import Headers

import config
import core.detect as detect

SLUG = "default"
FULL_UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36"
)


def make_request(headers=None, method="GET", protocol="HTTP/1.1"):
    return SimpleNamespace(headers=Headers(headers or {}),
                          environ={"SERVER_PROTOCOL": protocol}, method=method)


def human_headers():
    # Host first, User-Agent early: mirrors a real browser wire order.
    return {
        "Host": "127.0.0.1",
        "User-Agent": FULL_UA,
        "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
        "Accept-Language": "en-US,en;q=0.9",
        "Accept-Encoding": "gzip, deflate, br",
        "Sec-Fetch-Site": "none",
        "Sec-Fetch-User": "?1",
        "Sec-Fetch-Mode": "navigate",
        "Sec-Fetch-Dest": "document",
        "Upgrade-Insecure-Requests": "1",
        "Sec-CH-UA": '"Chromium";v="126", "Not-A.Brand";v="99"',
        "Sec-CH-UA-Mobile": "?0",
        "Connection": "keep-alive",
        "Referer": f"http://127.0.0.1/c/{SLUG}",
    }


def test_empty_ua_is_hard_bot():
    req = make_request({"Accept": "text/html"})
    result = detect.analyze(req, "8.8.8.8", SLUG)
    assert result["hard"] is True
    assert "ua:empty" in result["reasons"]
    assert result["score"] >= 30


def test_office_ua_is_hard_bot():
    req = make_request({
        "User-Agent": "Mozilla/5.0 (compatible; MSIE 9.0; Windows NT 6.1; "
                      "Microsoft Office Existence Discovery)",
    })
    result = detect.analyze(req, "8.8.8.8", SLUG)
    assert result["hard"] is True
    assert any(reason.startswith("ua:office") for reason in result["reasons"])


def test_full_chrome_headers_score_below_threshold():
    result = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG)
    assert result["score"] < config.BOT_THRESHOLD, result
    assert result["hard"] is False


def test_scanner_cidr_adds_weight():
    base = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG, {}, None)
    scanner = detect.analyze(make_request(human_headers()), "13.107.6.152", SLUG, {}, None)
    assert scanner["score"] - base["score"] >= config.CIDR_WEIGHT
    assert "ip:scanner-range" in scanner["reasons"]


def test_missing_headers_add_weight():
    full = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG)
    minimal = detect.analyze(make_request({"User-Agent": FULL_UA}), "8.8.8.8", SLUG)
    assert minimal["score"] > full["score"]
    assert "missing-accept" in minimal["reasons"]
    assert "missing-sec-fetch-mode" in minimal["reasons"]
    assert "missing-sec-fetch-user" in minimal["reasons"]


def test_client_hint_gaps_penalised():
    headers = human_headers()
    del headers["Sec-CH-UA"]
    result = detect.analyze(make_request(headers), "8.8.8.8", SLUG)
    assert "missing-client-hints" in result["reasons"]


def test_host_not_first_and_ua_late_penalised():
    headers = human_headers()
    host = headers.pop("Host")
    headers["Host"] = host
    ua = headers.pop("User-Agent")
    headers["User-Agent"] = ua
    result = detect.analyze(make_request(headers), "8.8.8.8", SLUG)
    assert "header-order:host-not-first" in result["reasons"]
    assert "header-order:ua-late" in result["reasons"]


@pytest.mark.parametrize("method", ["HEAD", "OPTIONS"])
def test_non_get_methods_add_weight(method):
    get = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG)
    other = detect.analyze(make_request(human_headers(), method=method), "8.8.8.8", SLUG)
    assert other["score"] == get["score"] + 12


def test_marked_reason_adds_strong_weight():
    plain = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG)
    marked = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG, None, "honeypot")
    assert marked["score"] - plain["score"] == config.STRONG_BOT_MARK_DB


def test_datacenter_intel_adds_weight_and_hardens():
    plain = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG, None, None)
    hosted = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG,
                            {"hosting": 1, "org": "Amazon.com, Inc."}, None)
    assert hosted["score"] > plain["score"]
    assert "ip:datacenter" in hosted["reasons"]
    assert "ip:cloud-asn" in hosted["reasons"]
    assert "ip:scanner-asn(aws)" in hosted["reasons"]
    assert hosted["hard"] is True


def test_mobile_intel_reduces_score():
    plain = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG, None, None)
    mobile = detect.analyze(make_request(human_headers()), "8.8.8.8", SLUG,
                            {"mobile": 1, "hosting": 0, "org": "T-Mobile"}, None)
    assert mobile["score"] < plain["score"]
