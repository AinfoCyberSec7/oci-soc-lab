#!/usr/bin/python3 -I
"""Upload one file to the Backblaze B2 archive bucket with the write-only key.

usage: b2_upload.py check                      -> proves the key: bucket name and capabilities
       b2_upload.py put <local-file> <object>  -> prints "ok <bytes> <sha1>"
Key file /etc/soc-archive/b2.key: line 1 keyID, line 2 applicationKey. Neither is ever printed.
Standard library only; B2 checks the SHA-1 on arrival and rejects a damaged upload.
"""
import base64
import hashlib
import json
import os
import sys
import urllib.error
import urllib.parse
import urllib.request

KEYF = "/etc/soc-archive/b2.key"
CONF = "/etc/soc-archive/harvest.conf"
API = "https://api.backblazeb2.com/b2api/v2"


def conf():
    c = {}
    with open(CONF) as f:
        for line in f:
            line = line.strip()
            if line and not line.startswith("#") and "=" in line:
                k, v = line.split("=", 1)
                c[k] = v
    return c


def call(url, headers, data=None):
    req = urllib.request.Request(url, data=data, headers=headers, method="POST" if data is not None else "GET")
    try:
        with urllib.request.urlopen(req, timeout=300) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            code = json.load(e).get("code", "")
        except Exception:
            code = ""
        sys.exit(f"b2 HTTP {e.code} {code}".strip())


def authorize():
    with open(KEYF) as f:
        kid, akey = [x.strip() for x in f.read().splitlines()[:2]]
    basic = base64.b64encode(f"{kid}:{akey}".encode()).decode()
    a = call(f"{API}/b2_authorize_account", {"Authorization": "Basic " + basic})
    allowed = a.get("allowed", {})
    want = conf()["B2_BUCKET"]
    if allowed.get("bucketName") != want:
        sys.exit(f"key is not limited to bucket {want}")
    if "writeFiles" not in allowed.get("capabilities", []):
        sys.exit("key cannot write files")
    return a


def main():
    if len(sys.argv) >= 2 and sys.argv[1] == "check":
        a = authorize()
        caps = a["allowed"]["capabilities"]
        risky = [c for c in caps if c in ("readFiles", "deleteFiles", "writeBuckets", "deleteBuckets", "writeKeys", "deleteKeys", "bypassGovernance")]
        print(f"bucket {a['allowed']['bucketName']}  capabilities: {' '.join(sorted(caps))}")
        print("key scope: write-only (good)" if not risky else f"WARNING: key also allows {' '.join(risky)}")
        return
    if len(sys.argv) != 4 or sys.argv[1] != "put":
        sys.exit(__doc__)
    path, name = sys.argv[2], sys.argv[3]
    size = os.path.getsize(path)
    sha1 = hashlib.sha1()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            sha1.update(chunk)
    a = authorize()
    u = call(f"{a['apiUrl']}/b2api/v2/b2_get_upload_url",
             {"Authorization": a["authorizationToken"], "Content-Type": "application/json"},
             json.dumps({"bucketId": a["allowed"]["bucketId"]}).encode())
    with open(path, "rb") as f:
        r = call(u["uploadUrl"], {
            "Authorization": u["authorizationToken"],
            "X-Bz-File-Name": urllib.parse.quote(name, safe="/"),
            "Content-Type": "application/octet-stream",
            "Content-Length": str(size),
            "X-Bz-Content-Sha1": sha1.hexdigest(),
        }, f)
    if r.get("contentLength") != size or r.get("contentSha1") != sha1.hexdigest():
        sys.exit("b2 upload mismatch")
    print(f"ok {size} {sha1.hexdigest()}")


if __name__ == "__main__":
    main()
