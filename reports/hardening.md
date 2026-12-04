# Detection hardening report

Scope: `core/detect.py`, `core/cidr.py`, `core/intel.py`, `data/scanner_ranges.txt`, `tools/ua_report.py`. `app.py` and templates unchanged.

## Changes

- Rebuilt `HARD_UA` into weighted groups. Email security gateways (Proofpoint, Mimecast, Barracuda, IronPort, Symantec/MessageLabs, Forcepoint, Safe Links/URL Defense/LinkProtect) and headless/sandbox/browser-automation UAs are HARD bots at weight 60-65. Reputation/sandbox UAs (urlscan, VirusTotal, urlquery, Hybrid Analysis, any.run, Joe Sandbox, Triage, Cuckoo, MetaDefender) are also HARD. Monitors and crawlers remain hard at lower weight. HTTP libraries now cover httpx/aiohttp/undici/reqwest/CFNetwork/Guzzle/Apache HttpClient and more, all anchored.
- Added soft JS-detection signals: missing `Sec-Fetch-Site/User/Mode/Dest`, missing `Upgrade-Insecure-Requests`, missing `Accept-Language` on Chromium, UA-platform vs `Sec-CH-UA-Platform` mismatch, Chrome major under 110 with client hints present, HTTP/1.1 without keep-alive on Chromium, Host not first, UA outside the first three header slots. Sec-Fetch / Upgrade checks only apply to browser-like UAs so non-browser libraries are not double-penalized.
- Extended `data/scanner_ranges.txt` to 113 unique, valid entries (95 IPv4, 18 IPv6) covering Microsoft 365/EOP/Safe Links/Azure, AWS, GCP, Cloudflare, Proofpoint, Mimecast, Barracuda, Cisco IronPort and Zscaler. The file is deduplicated and parses cleanly.
- `core/intel.py`: requests `proxy`/`mobile`, decodes flags into separate boolean fields, flags known scanner ASNs offline (keyword map), treats hosting as a strong signal, and handles ip-api 429 / `"Too many requests"` with a shared cooldown and `X-Ttl`/`Retry-After` backoff. All state stays lock-protected and fetching stays on daemon threads.
- `core/detect.py` scores `ip:scanner-asn` as a hard +35, hosting as +30, proxy +20, and subtracts 6 for mobile carriers.
- `tools/ua_report.py`: CLI taking a UA plus `--header NAME:VALUE` (repeatable) or `--headers` JSON, printing score, hard flag, threshold and verdict.

## Verification

```
$ python tools/ua_report.py "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) OfficeExistenceDiscovery" --header "Connection: keep-alive" --header "Accept: */*" --header "Accept-Language: en-US" --header "Accept-Encoding: gzip, deflate" --header "Referer: https://fastlink.local/c/demo"
score: 77
hard: true
threshold: 55
verdict: bot
reasons:
  - ua:office365
  - header-order:ua-late
  - keep-alive-token

$ python tools/ua_report.py "Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) HeadlessChrome/126.0.0.0 Safari/537.36" --header "Connection: keep-alive" --header "Accept: */*" --header "Accept-Language: en-US" --header "Referer: https://fastlink.local/c/demo"
score: 184
hard: true
threshold: 55
verdict: bot
reasons:
  - ua:headless-browser
  - missing-client-hints
  - missing-accept-encoding
  - missing-sec-fetch-site
  - missing-sec-fetch-user
  - missing-sec-fetch-mode
  - missing-sec-fetch-dest
  - missing-upgrade-insecure-requests
  - header-order:ua-late
  - keep-alive-token

$ python tools/ua_report.py "python-requests/2.31.0" --header "Connection: keep-alive" --header "Accept: */*" --header "Referer: https://fastlink.local/c/demo"
score: 104
hard: true
threshold: 55
verdict: bot
reasons:
  - ua:http-library
  - missing-accept-language
  - missing-accept-encoding
  - header-order:ua-late
  - keep-alive-token

$ python tools/ua_report.py chrome126 --header "Connection: keep-alive" --header "sec-ch-ua: Chromium" --header "sec-ch-ua-mobile: ?0" --header 'sec-ch-ua-platform: "Windows"' --header "Upgrade-Insecure-Requests: 1" --header "User-Agent: Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36" --header "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" --header "Sec-Fetch-Site: same-origin" --header "Sec-Fetch-Mode: navigate" --header "Sec-Fetch-User: ?1" --header "Sec-Fetch-Dest: document" --header "Accept-Encoding: gzip, deflate, br" --header "Accept-Language: en-US,en;q=0.9" --header "Referer: https://fastlink.local/c/demo"
score: 17
hard: false
threshold: 55
verdict: allow
reasons:
  - header-order:ua-late
  - keep-alive-token

$ python tools/ua_report.py "Mozilla/5.0 (iPhone; CPU iPhone OS 17_5 like Mac OS X) AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.5 Mobile/15E148 Safari/604.1" --header "Connection: keep-alive" --header "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8" --header "Accept-Language: en-US,en;q=0.9" --header "Accept-Encoding: gzip, deflate, br" --header "Referer: https://fastlink.local/c/demo" --header "Sec-Fetch-Site: same-origin" --header "Sec-Fetch-Mode: navigate" --header "Sec-Fetch-User: ?1" --header "Sec-Fetch-Dest: document" --header "Upgrade-Insecure-Requests: 1"
score: 17
hard: false
threshold: 55
verdict: allow
reasons:
  - header-order:ua-late
  - keep-alive-token

$ python tools/ua_report.py android --header "Connection: keep-alive" --header "sec-ch-ua: Chromium" --header "sec-ch-ua-mobile: ?1" --header 'sec-ch-ua-platform: "Android"' --header "Upgrade-Insecure-Requests: 1" --header "User-Agent: Mozilla/5.0 (Linux; Android 14; Pixel 8) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Mobile Safari/537.36" --header "Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,*/*;q=0.8" --header "Sec-Fetch-Site: same-origin" --header "Sec-Fetch-Mode: navigate" --header "Sec-Fetch-User: ?1" --header "Sec-Fetch-Dest: document" --header "Accept-Encoding: gzip, deflate, br" --header "Accept-Language: en-US,en;q=0.9" --header "Referer: https://fastlink.local/c/demo"
score: 17
hard: false
threshold: 55
verdict: allow
reasons:
  - header-order:ua-late
  - keep-alive-token
```

## Notes

- Real Chrome/Safari on HTTP/1.1 currently collect a `header-order:ua-late` +12 because Chrome/Safari emit `Connection` and client-hint headers before `User-Agent`. This is intentional margin; the score stays far below the 55 threshold. If false positives appear, drop that weight to 8.
- With no `Connection` header at all a real Chromium UA gains `http-1.1-no-keepalive` and the missing server-ish signals, but still only reaches the low 40s before IP intel.
- IPv6 entries cover Microsoft, GCP, AWS and Cloudflare. Published ranges only; URL scanners and sandboxes mostly egress from those clouds, so provider ranges do the heavy lifting.
- `hosting` is intentionally not hard (many real users on VPN/datacenter), while a known scanner ASN keyword is hard.
