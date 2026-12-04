import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from werkzeug.test import EnvironBuilder

import config
import core.detect as detect

DEFAULT_HEADERS = [
    ("Host", "fastlink.local"),
]


def build_request(ua, headers, ip, method, slug):
    ordered = list(headers)
    if not any(name.lower() == "host" for name, _ in ordered):
        ordered = DEFAULT_HEADERS + ordered
    if not any(name.lower() == "user-agent" for name, _ in ordered):
        ordered.append(("User-Agent", ua))
    builder = EnvironBuilder(
        method=method,
        path=f"/c/{slug}",
        headers=ordered,
        environ_base={"SERVER_PROTOCOL": "HTTP/1.1", "REMOTE_ADDR": ip},
    )
    return builder.get_request()


def main(argv=None):
    parser = argparse.ArgumentParser(description="Score a User-Agent against FastLink detection.")
    parser.add_argument("ua", help="User-Agent string")
    parser.add_argument("--headers", default="{}", help="JSON object of extra headers")
    parser.add_argument("--header", action="append", default=[], metavar="NAME:VALUE",
                        help="extra header, repeatable")
    parser.add_argument("--ip", default="", help="Client IP to test against scanner ranges")
    parser.add_argument("--method", default="GET")
    parser.add_argument("--slug", default="demo")
    args = parser.parse_args(argv)

    try:
        parsed = json.loads(args.headers)
    except ValueError as exc:
        parser.error(f"invalid --headers JSON: {exc}")
    if not isinstance(parsed, dict):
        parser.error("--headers must be a JSON object")

    pairs = list(parsed.items())
    for raw in args.header:
        name, sep, value = raw.partition(":")
        if not sep:
            parser.error(f"invalid --header (expected NAME:VALUE): {raw}")
        pairs.append((name.strip(), value.strip()))

    request = build_request(args.ua, pairs, args.ip, args.method, args.slug)
    result = detect.analyze(request, args.ip, args.slug)
    score = result["score"]
    verdict = "bot" if result["hard"] or score >= config.BOT_THRESHOLD else "allow"

    print(f"score: {score}")
    print(f"hard: {str(result['hard']).lower()}")
    print(f"threshold: {config.BOT_THRESHOLD}")
    print(f"verdict: {verdict}")
    print("reasons:")
    for reason in result["reasons"]:
        print(f"  - {reason}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
