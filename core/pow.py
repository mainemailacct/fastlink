import hashlib
import hmac
import time

import config


def _sign(payload):
    return hmac.new(config.SECRET_KEY.encode(), payload.encode(), hashlib.sha256).hexdigest()[:40]


def leading_zero_bits(digest):
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        for shift in range(7, -1, -1):
            if byte & (1 << shift):
                return bits
            bits += 1
        return bits
    return bits


def issue(slug, difficulty):
    exp = int(time.time()) + config.POW_TTL
    payload = f"{exp}.{slug}.{difficulty}"
    return f"{payload}.{_sign(payload)}", difficulty, exp


def verify(challenge, nonce, slug):
    challenge = "" if challenge is None else str(challenge)
    nonce = "" if nonce is None else str(nonce)
    parts = (challenge or "").split(".")
    if len(parts) != 4:
        return False, "malformed"
    try:
        exp = int(parts[0])
        difficulty = int(parts[2])
    except ValueError:
        return False, "malformed"
    if parts[1] != slug:
        return False, "slug-mismatch"
    if difficulty < 1 or difficulty > config.POW_MAX_DIFFICULTY:
        return False, "difficulty-out-of-range"
    if exp < time.time():
        return False, "expired"
    if not nonce or len(nonce) > 64:
        return False, "nonce"
    if not hmac.compare_digest(parts[3], _sign(".".join(parts[:3]))):
        return False, "signature"
    digest = hashlib.sha256(f"{challenge}:{nonce}".encode()).digest()
    if leading_zero_bits(digest) < difficulty:
        return False, "insufficient-work"
    return True, "ok"
