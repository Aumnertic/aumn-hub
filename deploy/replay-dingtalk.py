#!/usr/bin/env python3
"""Replay a D1 export of ordered {id, raw_json} records into aumn-hub."""
import argparse
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *_args, **_kwargs):
        return None


def replay(file, url, secret, after):
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), NoRedirect())
    last = after
    previous = 0
    inserted = duplicates = 0
    with file.open(encoding="utf-8") as stream:
        for line_number, line in enumerate(stream, start=1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
                row_id, data = row["id"], row["raw_json"]
                if type(row_id) is not int or row_id <= previous or not isinstance(data, str):
                    raise ValueError
                encoded = data.encode("utf-8")
            except (KeyError, TypeError, ValueError):
                raise ValueError(f"Invalid or unordered D1 row on line {line_number}. Last confirmed D1 ID {last}") from None
            previous = row_id
            if row_id <= after:
                continue
            request = urllib.request.Request(url, data=encoded, method="POST", headers={
                "Content-Type": "application/json; charset=utf-8", "Authorization": f"Bearer {secret}",
            })
            try:
                with opener.open(request, timeout=15) as response:
                    receipt = json.loads(response.read(8192))
                    if response.status != 200 or not isinstance(receipt, dict) or receipt.get("ok") is not True:
                        raise ValueError("Invalid Hub receipt")
                    if type(receipt.get("duplicate")) is not bool or type(receipt.get("id")) is not int:
                        raise ValueError("Invalid Hub receipt")
            except (OSError, ValueError) as error:
                reason = f"HTTP {error.code}" if isinstance(error, urllib.error.HTTPError) else type(error).__name__
                raise RuntimeError(f"D1 ID {row_id} failed ({reason}). Last confirmed D1 ID {last}") from None
            last = row_id
            if receipt["duplicate"]:
                duplicates += 1
            else:
                inserted += 1
    return {"last_d1_id": last, "inserted": inserted, "duplicates": duplicates}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("export", type=Path)
    parser.add_argument(
        "--url",
        required=True,
        help="Explicit Hub DingTalk webhook URL (e.g. https://hub.example.com/webhooks/dingtalk or http://127.0.0.1:<port>/webhooks/dingtalk)",
    )
    parser.add_argument("--after-id", type=int, default=0)
    args = parser.parse_args()
    url = urllib.parse.urlsplit(args.url)
    if (url.path != "/webhooks/dingtalk" or not url.hostname or url.fragment or url.query
            or url.username is not None or url.password is not None
            or (url.scheme != "https" and
                not (url.scheme == "http" and url.hostname in ("localhost", "127.0.0.1", "::1")))):
        parser.error("use the Hub HTTPS DingTalk endpoint or loopback HTTP")
    secret = os.environ.get("WEBHOOK_SECRET", "")
    if not secret or any(not 33 <= ord(char) <= 126 for char in secret):
        parser.error("set WEBHOOK_SECRET to the Hub DingTalk Bearer credential")
    if args.after_id < 0:
        parser.error("--after-id must be nonnegative")
    try:
        print(json.dumps(replay(args.export, args.url, secret, args.after_id)))
    except (OSError, RuntimeError, ValueError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
