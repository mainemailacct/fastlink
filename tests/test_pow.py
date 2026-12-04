import hashlib
import time

import config
import core.pow as pow


def solve(challenge, difficulty, limit=2_000_000):
    for nonce in range(limit):
        digest = hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()
        if pow.leading_zero_bits(digest) >= difficulty:
            return str(nonce)
    raise AssertionError("could not solve challenge")


def test_issue_verify_roundtrip():
    challenge, difficulty, exp = pow.issue("default", 8)
    assert exp > time.time()
    nonce = solve(challenge, difficulty)
    ok, reason = pow.verify(challenge, nonce, "default")
    assert (ok, reason) == (True, "ok")


def test_wrong_slug_rejected():
    challenge, difficulty, _ = pow.issue("default", 8)
    nonce = solve(challenge, difficulty)
    ok, reason = pow.verify(challenge, nonce, "payroll")
    assert (ok, reason) == (False, "slug-mismatch")


def test_expired_timestamp_rejected():
    exp = int(time.time()) - 10
    payload = f"{exp}.default.8"
    challenge = f"{payload}.{pow._sign(payload)}"
    nonce = solve(challenge, 8)
    ok, reason = pow.verify(challenge, nonce, "default")
    assert (ok, reason) == (False, "expired")


def test_tampered_signature_rejected():
    challenge, difficulty, _ = pow.issue("default", 8)
    nonce = solve(challenge, difficulty)
    tampered = challenge[:-1] + ("0" if challenge[-1] != "0" else "1")
    ok, reason = pow.verify(tampered, nonce, "default")
    assert (ok, reason) == (False, "signature")


def test_insufficient_work_rejected():
    challenge, _, _ = pow.issue("default", config.POW_MAX_DIFFICULTY)
    nonce = 0
    while pow.leading_zero_bits(hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()) \
            >= config.POW_MAX_DIFFICULTY:
        nonce += 1
    ok, reason = pow.verify(challenge, str(nonce), "default")
    assert (ok, reason) == (False, "insufficient-work")


def test_malformed_and_nonce_and_range():
    assert pow.verify("nope", "1", "default") == (False, "malformed")
    challenge, difficulty, _ = pow.issue("default", 8)
    nonce = solve(challenge, difficulty)
    assert pow.verify(challenge, "", "default") == (False, "nonce")
    assert pow.verify(challenge, "x" * 65, "default") == (False, "nonce")

    exp = int(time.time()) + 60
    payload = f"{exp}.default.{config.POW_MAX_DIFFICULTY + 5}"
    out_of_range = f"{payload}.{pow._sign(payload)}"
    assert pow.verify(out_of_range, nonce, "default") == (False, "difficulty-out-of-range")


def test_leading_zero_bits():
    assert pow.leading_zero_bits(b"\x00\x00") == 16
    assert pow.leading_zero_bits(b"\x80") == 0
    assert pow.leading_zero_bits(b"\x40") == 1
    assert pow.leading_zero_bits(b"\xff") == 0
