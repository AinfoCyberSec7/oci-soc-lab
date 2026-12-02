#!/usr/bin/python3 -I
"""Export one UTC day of documents from an Elastic index as NDJSON on stdout.

usage: es_export.py <index> <date-field> <YYYY-MM-DD>
Uses the harvest's own read-only API key (/etc/soc-archive/es-api-key); never prints it.
Fails (exit 4) instead of silently truncating if a day holds more than 10,000 documents.
"""
import json
import re
import ssl
import sys
import urllib.error
import urllib.request

CONF = "/etc/soc-archive/harvest.conf"
KEYF = "/etc/soc-archive/es-api-key"
CA = "/etc/elastic-agent-certs/ca.crt"


def conf():
    c = {}
    with open(CONF) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k] = v
    return c


def main():
    if len(sys.argv) != 4:
        sys.exit(__doc__)
    index, field, day = sys.argv[1:]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", day):
        sys.exit("bad day")
    with open(KEYF) as f:
        key = f.read().strip()
    body = {
        "size": 10000,
        "track_total_hits": True,
        "sort": [{field: "asc"}],
        "query": {"range": {field: {"gte": day, "lt": day + "||+1d", "time_zone": "UTC"}}},
    }
    req = urllib.request.Request(
        conf()["ES_URL"] + "/" + index + "/_search",
        data=json.dumps(body).encode(),
        headers={"Authorization": "ApiKey " + key, "Content-Type": "application/json"},
        method="POST",
    )
    ctx = ssl.create_default_context(cafile=CA)
    try:
        with urllib.request.urlopen(req, context=ctx, timeout=120) as r:
            res = json.load(r)
    except urllib.error.HTTPError as e:
        sys.exit(f"elastic HTTP {e.code} for {index}")
    total = res["hits"]["total"]["value"]
    if total > 10000:
        print(f"{index}: {total} documents on {day}, more than one page", file=sys.stderr)
        sys.exit(4)
    for h in res["hits"]["hits"]:
        print(json.dumps({"_index": h["_index"], "_id": h["_id"], "_source": h["_source"]},
                         separators=(",", ":"), sort_keys=True))


if __name__ == "__main__":
    main()
