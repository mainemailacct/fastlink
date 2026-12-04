import base64
import hmac
import ipaddress
import json
import os
import re
import time
from urllib.parse import urlparse

from flask import (Blueprint, Flask, Response, abort, jsonify, make_response, redirect,
                   render_template, request)

import config
import core.campaigns as campaigns
import core.detect as detect
import core.intel as intel
import core.pow as pow
import core.proxy as proxy
import core.security as security
import core.store as store

GIF = base64.b64decode("R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7")
FAVICON = (
    '<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 32 32">'
    '<rect width="32" height="32" rx="7" fill="#1a56db"/>'
    '<path d="M9 10h14v3H9zm0 5h14v3H9zm0 5h9v3H9z" fill="#fff"/></svg>'
).encode()
LOOPBACK = {"127.0.0.1", "::1"}
SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,63}$")
MODES = {"redirect", "inline", "proxy"}
THEMES = {"document", "sharepoint", "invoice"}


def client_ip():
    if config.TRUST_PROXY:
        forwarded = request.headers.get("X-Forwarded-For", "")
        candidate = forwarded.split(",")[0].strip()
    else:
        candidate = request.remote_addr or ""
    try:
        return str(ipaddress.ip_address(candidate))
    except ValueError:
        return request.remote_addr or ""


def harden(resp, extra=None):
    resp.headers["X-Content-Type-Options"] = "nosniff"
    resp.headers["X-Robots-Tag"] = config.NOINDEX
    resp.headers["Referrer-Policy"] = "strict-origin-when-cross-origin"
    resp.headers["Permissions-Policy"] = "geolocation=(), microphone=(), camera=()"
    resp.headers["X-Frame-Options"] = "SAMEORIGIN"
    if extra:
        resp.headers.update(extra)
    return resp


def create_app():
    app = Flask(__name__, static_folder="static", template_folder="templates")
    app.config["SECRET_KEY"] = config.SECRET_KEY
    app.config["MAX_CONTENT_LENGTH"] = 256 * 1024

    admin = Blueprint("admin", __name__, url_prefix="/" + config.ADMIN_PATH)

    store.init(config.DB_PATH)
    campaigns.configure(config.CAMPAIGNS_PATH)
    store.prune(config.RATE_MAX_ROWS)

    def decoy(cfg, slug, reasons, score):
        resp = make_response(render_template(
            f"decoy_{cfg['theme']}.html" if os.path.exists(
                os.path.join(app.template_folder, f"decoy_{cfg['theme']}.html")
            ) else "decoy_document.html",
            cfg=cfg, slug=slug, reasons=reasons, score=score, ip=client_ip(),
        ))
        resp = harden(resp, {"Cache-Control": "private, max-age=0, must-revalidate"})
        resp.headers["X-FastLink-Verdict"] = "bot"
        return resp

    def challenge(cfg, slug, difficulty, why):
        challenge_value, bits, exp = pow.issue(slug, difficulty)
        resp = make_response(render_template(
            "challenge.html", cfg=cfg, slug=slug, challenge=challenge_value,
            difficulty=bits, expires=exp, why=why,
        ))
        resp = harden(resp, {
            "Cache-Control": "no-store",
            "Content-Security-Policy": "default-src 'none'; script-src 'unsafe-inline'; "
                                       "style-src 'unsafe-inline'; img-src data:; "
                                       "connect-src 'self'; base-uri 'none'; form-action 'none'",
        })
        resp.headers["X-FastLink-Verdict"] = "challenge"
        return resp

    def payload(cfg, slug):
        mode = (cfg.get("mode") or "redirect").lower()
        target = cfg.get("target") or "/"
        if mode == "redirect":
            resp = redirect(target, code=302)
            resp = harden(resp, {"Cache-Control": "no-store"})
            resp.headers["X-FastLink-Verdict"] = "human"
            return resp
        if mode == "proxy":
            try:
                body, status, headers, ctype = proxy.fetch(target)
                resp = Response(body, status=status, content_type=ctype)
                for key, value in headers.items():
                    if key.lower() in ("cache-control", "expires", "last-modified", "etag"):
                        continue
                    resp.headers[key] = value
                resp = harden(resp, {"Cache-Control": "no-store"})
                resp.headers["X-FastLink-Verdict"] = "human"
                return resp
            except Exception:
                pass
        resp = make_response(render_template("payload_inline.html", cfg=cfg, target=target))
        resp = harden(resp, {"Cache-Control": "no-store"})
        resp.headers["X-FastLink-Verdict"] = "human"
        return resp

    def link_too_young(cfg):
        min_age = int(cfg.get("min_age") or config.LINK_MIN_AGE or 0)
        if min_age <= 0:
            return False
        try:
            age = time.time() - os.stat(config.CAMPAIGNS_PATH).st_mtime
        except OSError:
            return False
        return age < min_age

    def validate_campaign(payload, existing=None):
        existing = dict(existing or {})
        errors = []
        slug = str(payload.get("slug") or "").strip().lower()
        if not SLUG_RE.match(slug):
            errors.append("slug: 1-64 chars, a-z 0-9 _ -, must start alphanumeric")

        cfg = dict(existing)

        if "mode" in payload:
            mode = str(payload.get("mode") or "").strip().lower()
            if mode not in MODES:
                errors.append("mode: redirect, inline or proxy")
            else:
                cfg["mode"] = mode
        elif not cfg.get("mode"):
            cfg["mode"] = "redirect"

        if "target" in payload:
            target = str(payload.get("target") or "").strip()
            parsed = urlparse(target)
            if parsed.scheme not in ("http", "https") or not parsed.netloc:
                errors.append("target: absolute http(s) URL required")
            elif len(target) > 2000:
                errors.append("target: max 2000 chars")
            else:
                cfg["target"] = target
        elif not cfg.get("target"):
            errors.append("target: absolute http(s) URL required")

        if "theme" in payload:
            theme = str(payload.get("theme") or "").strip().lower()
            if theme not in THEMES:
                errors.append("theme: document, sharepoint or invoice")
            else:
                cfg["theme"] = theme
        elif not cfg.get("theme"):
            cfg["theme"] = "document"

        if "difficulty" in payload:
            try:
                difficulty = int(payload.get("difficulty"))
            except (TypeError, ValueError):
                errors.append("difficulty: integer")
            else:
                if difficulty < 1 or difficulty > config.POW_MAX_DIFFICULTY:
                    errors.append(f"difficulty: 1-{config.POW_MAX_DIFFICULTY}")
                else:
                    cfg["difficulty"] = difficulty

        if "min_age" in payload:
            try:
                min_age = int(payload.get("min_age"))
            except (TypeError, ValueError):
                errors.append("min_age: integer seconds")
            else:
                if min_age < 0 or min_age > 2592000:
                    errors.append("min_age: 0-2592000 seconds")
                else:
                    cfg["min_age"] = min_age

        for key, limit in (("title", 120), ("brand", 60), ("note", 300),
                           ("file_name", 160), ("file_meta", 60)):
            if key in payload:
                cfg[key] = str(payload.get(key) or "").strip()[:limit]

        if "enabled" in payload:
            cfg["enabled"] = bool(payload.get("enabled"))

        return slug, cfg, errors

    def decide(slug, force_challenge=False):
        if slug not in campaigns.slugs():
            abort(404)
        cfg = campaigns.get(slug)
        if cfg.get("enabled") is False:
            abort(404)
        ip = client_ip()
        intel.warm(ip)

        if security.has_pass(request, ip, slug):
            response = payload(cfg, slug)
            store.record_hit(ip, slug, request.path, request.headers.get("User-Agent"), 0, "human",
                             ["cookie"], None, None, request.headers.get("Referer"), None)
            return response

        if link_too_young(cfg) and not force_challenge:
            store.record_hit(
                ip, slug, request.path, request.headers.get("User-Agent"), 0, "decoy",
                ["link-too-young"], None, None, request.headers.get("Referer"),
                request.headers.get("Host"),
            )
            return decoy(cfg, slug, ["link-too-young"], 0)

        cache = intel.cached(ip)
        marked = store.is_marked_bot(ip, config.IP_BOT_MARK_TTL)
        result = detect.analyze(request, ip, slug, cache, marked)
        score = result["score"]

        rate = store.count_hits(ip, config.RATE_WINDOW)
        if rate >= config.RATE_BOT_LIMIT:
            score += 15
            result["reasons"].append("rate:burst")

        if result["hard"]:
            verdict = "bot"
        elif force_challenge or score < config.BOT_THRESHOLD:
            verdict = "challenge"
        else:
            verdict = "bot"

        store.record_hit(
            ip, slug, request.path, request.headers.get("User-Agent"), score, verdict,
            result["reasons"], (cache or {}).get("country"), (cache or {}).get("asn"),
            None, None,
        )

        if verdict == "bot":
            return decoy(cfg, slug, result["reasons"], score)

        base = int(cfg.get("difficulty") or config.POW_DEFAULT_DIFFICULTY)
        if force_challenge or score >= 35:
            base = min(base + 2, config.POW_MAX_DIFFICULTY)
        return challenge(cfg, slug, base, "verify")

    @app.route("/c/<slug>")
    def link(slug):
        return decide(slug)

    @app.route("/open/<slug>")
    def open_link(slug):
        return decide(slug, force_challenge=True)

    @app.post("/verify")
    def verify():
        data = request.get_json(silent=True)
        if not isinstance(data, dict):
            data = {}
        slug = str(data.get("slug") or "")
        if not slug:
            abort(400)
        if slug not in campaigns.slugs():
            abort(404)
        challenge = data.get("challenge")
        nonce = data.get("nonce")
        ok, reason = pow.verify(challenge, nonce, slug)
        ip = client_ip()
        if ok and not store.consume_pow(str(challenge), str(nonce), config.POW_TTL):
            ok, reason = False, "replay"
        if not ok:
            if reason not in ("expired", "replay"):
                if store.record_pow_fail(ip, config.POW_TTL) >= 3:
                    store.mark_bot(ip, f"pow:{reason}", config.IP_BOT_MARK_TTL)
            resp = make_response(jsonify({"ok": False, "reason": reason}))
            return harden(resp, {"Cache-Control": "no-store"}), 400
        store.record_hit(ip, slug, "/verify", request.headers.get("User-Agent"), 0, "human",
                         ["pow-solved"], None, None, None, None)
        resp = make_response(jsonify({"ok": True, "next": f"/c/{slug}"}))
        security.grant(resp, request, ip, slug)
        return harden(resp, {"Cache-Control": "no-store"})

    @app.route("/hp/<slug>.gif")
    def honeypot(slug):
        ip = client_ip()
        store.mark_bot(ip, "honeypot", config.IP_BOT_MARK_TTL)
        store.record_hit(ip, slug, request.path, request.headers.get("User-Agent"), 99, "bot",
                         ["honeypot"], None, None, request.headers.get("Referer"),
                         request.headers.get("Host"))
        return harden(Response(GIF, mimetype="image/gif"),
                      {"Cache-Control": "no-store"})

    @app.route("/robots.txt")
    def robots():
        body = "User-agent: *\nAllow: /\nDisallow: /c/\nDisallow: /open/\nDisallow: /verify\nDisallow: /hp/\n"
        return harden(Response(body, mimetype="text/plain"))

    @app.route("/favicon.ico")
    def favicon():
        return harden(Response(FAVICON, mimetype="image/svg+xml"),
                      {"Cache-Control": "public, max-age=604800"})

    @app.route("/sitemap.xml")
    def sitemap():
        from xml.sax.saxutils import escape
        items = "".join(
            f"<url><loc>{escape(request.url_root)}c/{escape(s)}</loc></url>" for s in campaigns.slugs()
        )
        xml = f'<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">{items}</urlset>'
        return harden(Response(xml, mimetype="application/xml"))

    @app.route("/healthz")
    def healthz():
        return harden(jsonify({"ok": True, "hits": store.stats()["total_hits"],
                               "mark_loopback": config.MARK_LOOPBACK}))

    def admin_auth():
        header = request.headers.get("Authorization", "")
        user = ""
        password = ""
        if header.startswith("Basic "):
            try:
                raw = base64.b64decode(header.split(" ", 1)[1]).decode()
                user, _, password = raw.partition(":")
            except (ValueError, UnicodeDecodeError):
                pass
        user_ok = hmac.compare_digest(user, config.ADMIN_USER)
        pass_ok = hmac.compare_digest(password, config.ADMIN_PASS)
        return user_ok and pass_ok and bool(config.ADMIN_PASS)

    @app.before_request
    def gate_admin():
        prefix = "/" + config.ADMIN_PATH
        if not (request.path == prefix or request.path.startswith(prefix + "/")):
            return None
        if admin_auth():
            return None
        if config.ADMIN_PASS:
            resp = Response("Authentication required", 401)
            resp.headers["WWW-Authenticate"] = 'Basic realm="FastLink"'
            return resp
        return Response("ADMIN_PASS not configured", 503)

    @admin.route("")
    def dashboard():
        return harden(make_response(render_template("dashboard.html")))

    @admin.get("/api/stats")
    def api_stats():
        return harden(jsonify({**store.stats(), "campaigns": store.per_slug(),
                               "slugs": campaigns.slugs(), "threshold": config.BOT_THRESHOLD}))

    @admin.get("/api/hits")
    def api_hits():
        verdict = request.args.get("verdict") or None
        try:
            limit = int(request.args.get("limit", 100))
        except ValueError:
            limit = 100
        limit = max(1, min(limit, 500))
        return harden(jsonify(store.recent(limit, verdict)))

    @admin.get("/api/bots")
    def api_bots():
        rows = store.recent(200, "bot")
        return harden(jsonify(rows))

    @admin.post("/api/unmark")
    def api_unmark():
        ip = (request.get_json(silent=True) or {}).get("ip")
        if ip:
            store.unmark_bot(ip)
        return harden(jsonify({"ok": True}))

    @admin.post("/api/mark")
    def api_mark():
        ip = (request.get_json(silent=True) or {}).get("ip")
        if ip:
            store.mark_bot(ip, "manual", config.IP_BOT_MARK_TTL)
        return harden(jsonify({"ok": True}))

    @admin.get("/api/campaigns")
    def api_campaigns():
        return harden(jsonify(campaigns.raw()))

    @admin.post("/api/campaign")
    def api_campaign_save():
        payload = request.get_json(silent=True)
        if not isinstance(payload, dict):
            return harden(jsonify({"ok": False, "errors": ["invalid JSON body"]})), 400
        slug_hint = str(payload.get("slug") or "").strip().lower()
        existing = campaigns.raw().get(slug_hint, {})
        slug, merged, errors = validate_campaign(payload, existing)
        if len(campaigns.slugs()) >= 200 and slug not in campaigns.slugs():
            errors.append("campaign limit reached (200)")
        if errors:
            return harden(jsonify({"ok": False, "errors": errors})), 400
        campaigns.put(slug, merged)
        return harden(jsonify({"ok": True, "slug": slug, "campaign": merged}))

    @admin.post("/api/campaign/delete")
    def api_campaign_delete():
        slug = str((request.get_json(silent=True) or {}).get("slug") or "").strip().lower()
        if not slug:
            return harden(jsonify({"ok": False, "errors": ["slug required"]})), 400
        if not campaigns.delete(slug):
            return harden(jsonify({"ok": False, "errors": ["unknown slug"]})), 404
        return harden(jsonify({"ok": True}))

    @app.get("/")
    def index():
        if not campaigns.slugs():
            return harden(Response("No campaigns configured", mimetype="text/plain"))
        return harden(redirect(f"/c/{campaigns.slugs()[0]}"))

    @app.errorhandler(404)
    def not_found(_):
        return harden(Response(render_template("not_found.html"), status=404,
                               mimetype="text/html"))

    @app.after_request
    def timing(resp):
        resp.headers["Server-Timing"] = "app"
        return resp

    app.register_blueprint(admin)

    for message in config.CONFIG_ERRORS:
        app.logger.warning(message)

    app.logger.warning("Admin console: /%s", config.ADMIN_PATH)
    return app


app = create_app()

if __name__ == "__main__":
    print(f"Admin console: http://127.0.0.1:{os.environ.get('PORT', '8000')}/{config.ADMIN_PATH}")
    _cert = os.environ.get("FL_TLS_CERT")
    _key = os.environ.get("FL_TLS_KEY")
    app.run(
        host="0.0.0.0",
        port=int(os.environ.get("PORT", "8000")),
        debug=False,
        ssl_context=(_cert, _key) if _cert and _key else None,
    )
