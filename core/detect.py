import re

import config
import core.cidr as cidr
import core.intel as intel_mod

HARD_UA = [
    (re.compile(r"microsoft office|microsoft outlook|msoffice|office/1[0-9]|officeexistencediscovery|microsoftpreview", re.I), "ua:office365", 60, True),
    (re.compile(r"proofpoint|mimecast|barracuda|ironport|symantec.*messag|messagelabs|forcepoint|url[- ]?defense|link[- ]?protect|safelinks|safe links|emailsecurity|mailguard|agari|valimail", re.I), "ua:secure-email-gateway", 60, True),
    (re.compile(r"urlscan\.io|virustotal|phishtank|hybrid[- ]?analysis|any\.run|tria\.ge|joesandbox|joe sandbox|cuckoo|urlquery|malwr|threatgrid|threat[- ]?intelligence|metadefender|opswat|virustotal", re.I), "ua:url-reputation", 60, True),
    (re.compile(r"headlesschrome|headless|selenium|webdriver|phantomjs|puppeteer|playwright|htmlunit|jsdom|slimerjs|nightmare|splash|chrome[- ]?headless|chrome-lighthouse", re.I), "ua:headless-browser", 65, True),
    (re.compile(r"lighthouse|pagespeed|gtmetrix|pingdom|uptimerobot|better ?uptime|statuscake|datadog/synthetics|newrelicpinger|site24x7|freshping|checkly|uptime\.com|montastic|hetrixtools|sematext|speedcurve|webpagetest", re.I), "ua:monitor", 55, True),
    (re.compile(r"^python-requests|^python-urllib|^python-httpx|^httpx/|^aiohttp|^curl/|^libcurl|^wget/|^go-http-client|^golang|^java/|^apache-httpclient|^okhttp|^axios|^node-fetch|^undici|^reqwest|^postmanruntime|^insomnia|^libwww-perl|^httpie|^powershell|^winhttp|^guzzlehttp|^restsharp|^dart/|^deno/|^bun/|^ruby|^php/|^faraday|^typhoeus|^http_request2|^paw/|^cfnetwork/", re.I), "ua:http-library", 60, True),
    (re.compile(r"googlebot|bingbot|duckduckbot|applebot|yandexbot|baiduspider|facebookexternalhit|slackbot|twitterbot|linkedinbot|telegrambot|discordbot|embedly|pinterestbot|redditbot|petalbot|semrushbot|ahrefsbot|mj12bot|dotbot|rogerbot", re.I), "ua:crawler", 55, True),
    (re.compile(r"mozilla/5\.0 \(compatible;", re.I), "ua:compatible-bot", 45, True),
]

CLOUD_ORG = re.compile(
    r"amazon|aws|microsoft|azure|google|cloud|digitalocean|linode|ovh|hetzner|vultr|contabo|"
    r"oracle|alibaba|tencent|leaseweb|scaleway|upcloud|m247|choopa|constant company|"
    r"server|hosting|datacenter|data center|colo",
    re.I,
)

HEADER_SIGNALS = [
    ("accept", "missing-accept", 12),
    ("accept-language", "missing-accept-language", 15),
    ("accept-encoding", "missing-accept-encoding", 12),
    ("sec-fetch-site", "missing-sec-fetch-site", 14),
    ("sec-fetch-user", "missing-sec-fetch-user", 12),
    ("sec-fetch-mode", "missing-sec-fetch-mode", 14),
    ("sec-fetch-dest", "missing-sec-fetch-dest", 14),
    ("upgrade-insecure-requests", "missing-upgrade-insecure-requests", 14),
    ("connection", "connection-header", 6),
]

BROWSER_UA = re.compile(r"chrome/|chromium|firefox/|safari/|edg/|opr/", re.I)
CHROMIUM_UA = re.compile(r"chrome/|chromium|edg/|opr/", re.I)
PLATFORM_UA = (
    (re.compile(r"windows nt", re.I), "windows"),
    (re.compile(r"android", re.I), "android"),
    (re.compile(r"iphone|ipad|ipod", re.I), "ios"),
    (re.compile(r"macintosh|mac os x", re.I), "macos"),
    (re.compile(r"cros", re.I), "chromeos"),
    (re.compile(r"linux", re.I), "linux"),
)


def _header_present(headers, name):
    return name in headers


def _platform_from_ua(ua):
    for pattern, name in PLATFORM_UA:
        if pattern.search(ua):
            return name
    return None


def _platform_from_hint(value):
    lowered = (value or "").lower()
    if "win" in lowered:
        return "windows"
    if "android" in lowered:
        return "android"
    if "ios" in lowered or "iphone" in lowered or "ipad" in lowered:
        return "ios"
    if "mac" in lowered:
        return "macos"
    if "chrome os" in lowered or "chromeos" in lowered or "cros" in lowered:
        return "chromeos"
    if "linux" in lowered:
        return "linux"
    return None


def analyze(req, ip, slug, intel=None, marked_reason=None):
    score = 0
    reasons = []
    hard = False

    ua = (req.headers.get("User-Agent") or "").strip()
    headers = req.headers

    if not ua:
        score += 30
        hard = True
        reasons.append("ua:empty")

    for pattern, reason, weight, is_hard in HARD_UA:
        if pattern.search(ua):
            score += weight
            if is_hard:
                hard = True
            reasons.append(reason)
            break

    browserish = bool(BROWSER_UA.search(ua))
    chromium = bool(CHROMIUM_UA.search(ua))

    if chromium and "sec-ch-ua" not in headers:
        score += 22
        reasons.append("missing-client-hints")
    if chromium and "sec-ch-ua" in headers and "sec-ch-ua-mobile" not in headers:
        score += 8
        reasons.append("partial-client-hints")

    if chromium and "sec-ch-ua-platform" in headers:
        ua_platform = _platform_from_ua(ua)
        hint_platform = _platform_from_hint(headers.get("sec-ch-ua-platform"))
        if ua_platform and hint_platform and ua_platform != hint_platform:
            score += 18
            reasons.append("ua-platform-mismatch")

    if chromium:
        major = re.search(r"chrome/(\d+)", ua, re.I)
        if major and "sec-ch-ua" in headers and int(major.group(1)) < 110:
            score += 16
            reasons.append("ua:old-chrome-client-hints")

    if re.search(r"outlook-i(os|android)|outlookmobile|outlook/", ua, re.I):
        score += 12
        reasons.append("ua:outlook-mobile")

    if re.search(r"safari/", ua, re.I) and not re.search(r"chrome/|chromium|edg/|opr/|fxios/", ua, re.I):
        skippable = {"sec-fetch-site", "sec-fetch-mode", "sec-fetch-dest", "sec-fetch-user",
                     "upgrade-insecure-requests"}
    else:
        skippable = set()

    if browserish:
        lowered = ua.lower()
        if "safari/" in lowered and "chrome/" not in lowered and "version/" not in lowered:
            score += 12
            reasons.append("ua:safari-without-version")
        if re.search(r"windows nt 10\.0.*windows nt 10\.0", lowered):
            score += 10
            reasons.append("ua:duplicate-platform")
        if "x11" in lowered and "windows nt" in lowered:
            score += 8
            reasons.append("ua:conflicting-platform")

    for header, reason, weight in HEADER_SIGNALS:
        if header in skippable:
            continue
        if header in ("sec-fetch-site", "sec-fetch-user", "sec-fetch-mode", "sec-fetch-dest",
                      "upgrade-insecure-requests") and not browserish:
            continue
        if not _header_present(headers, header):
            score += weight
            reasons.append(reason)

    keys = [key.lower() for key in req.headers.keys()]
    if keys:
        if keys[0] != "host":
            score += 14
            reasons.append("header-order:host-not-first")
        if "user-agent" in keys and keys.index("user-agent") > 2:
            score += 12
            reasons.append("header-order:ua-late")

    conn = (headers.get("Connection") or "").lower()
    if "keep-alive" in conn:
        score += 5
        reasons.append("keep-alive-token")

    protocol = req.environ.get("SERVER_PROTOCOL")
    if protocol == "HTTP/1.0":
        score += 12
        reasons.append("http-1.0")
    elif protocol == "HTTP/1.1" and chromium and "keep-alive" not in conn:
        score += 10
        reasons.append("http-1.1-no-keepalive")

    if req.method in ("HEAD", "OPTIONS"):
        score += 12
        reasons.append(f"method:{req.method}")

    if not req.headers.get("Referer"):
        score += 4
        reasons.append("no-referer")
    else:
        ref = req.headers.get("Referer", "")
        if slug and f"/c/{slug}" not in ref and f"/open/{slug}" not in ref:
            score += 6
            reasons.append("external-referer")

    if ip and cidr.is_scanner_ip(ip, config.SCANNER_CIDRS_PATH):
        score += config.CIDR_WEIGHT
        reasons.append("ip:scanner-range")

    if intel:
        scanner_org = intel.get("scanner_org") or intel_mod.classify(intel.get("org"))
        if scanner_org:
            score += 35
            hard = True
            reasons.append(f"ip:scanner-asn({scanner_org})")
        if intel.get("hosting"):
            score += config.DATACENTER_WEIGHT + 5
            reasons.append("ip:datacenter")
        if intel.get("proxy"):
            score += 20
            reasons.append("ip:proxy")
        org = intel.get("org") or ""
        if org and CLOUD_ORG.search(org):
            score += 12
            reasons.append("ip:cloud-asn")
        if intel.get("mobile"):
            score -= 6
            reasons.append("ip:mobile")

    if marked_reason:
        score += config.STRONG_BOT_MARK_DB
        reasons.append(f"ip:marked({marked_reason[:40]})")

    if score < 0:
        score = 0

    return {"score": score, "reasons": reasons, "hard": hard}
