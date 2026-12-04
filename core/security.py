from itsdangerous import BadSignature, SignatureExpired, URLSafeTimedSerializer

import config

_serializer = URLSafeTimedSerializer(config.SECRET_KEY, salt="fastlink-human-v1")


def _ip24(ip):
    if not ip:
        return ""
    if ":" in ip:
        return ":".join(ip.split(":")[:4])
    return ".".join(ip.split(".")[:3])


def _secure(req):
    if config.COOKIE_SECURE == "1":
        return True
    if config.COOKIE_SECURE == "0":
        return False
    if req.is_secure:
        return True
    if not config.TRUST_PROXY:
        return False
    return req.headers.get("X-Forwarded-Proto", "").split(",")[0].strip().lower() == "https"


def grant(resp, req, ip, slug):
    token = _serializer.dumps({"ip": _ip24(ip) if config.BIND_COOKIE_IP24 else "", "s": slug})
    resp.set_cookie(
        config.COOKIE_NAME,
        token,
        max_age=config.COOKIE_MAX_AGE,
        httponly=True,
        samesite="Lax",
        secure=_secure(req),
        path="/",
    )
    return resp


def has_pass(req, ip, slug):
    token = req.cookies.get(config.COOKIE_NAME)
    if not token:
        return False
    try:
        data = _serializer.loads(token, max_age=config.COOKIE_MAX_AGE)
    except (BadSignature, SignatureExpired):
        return False
    if data.get("s") != slug:
        return False
    if config.BIND_COOKIE_IP24 and data.get("ip") and data["ip"] != _ip24(ip):
        return False
    return True
