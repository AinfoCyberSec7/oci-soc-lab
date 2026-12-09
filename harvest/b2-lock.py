#!/usr/bin/env python3
"""Step H-6 for the Backblaze copy: Object Lock in GOVERNANCE mode for 730 days. Run on your Mac:
    python3 -I harvest/b2-lock.py           shows what it would do, changes nothing
    python3 -I harvest/b2-lock.py --apply   sets it

  1. bucket default retention: governance, 730 days -> every future daily upload is locked on arrival
  2. every file already archived: locked until 730 days after ITS upload (default applies to new files only)
Governance = the upload key (writeFiles only) and accidents can never delete early; only your master key,
used deliberately, could (e.g. a legal data-removal request). Asks for the master key (hidden, not stored).
"""
import base64
import datetime as _dt
import getpass
import json
import os
import sys
import urllib.error
import urllib.request

DAYS = 730
API = "https://api.backblazeb2.com/b2api/v2"


def local_bucket():
    f = os.path.join(os.path.dirname(os.path.abspath(__file__)), "archive.local.conf")
    for line in open(f) if os.path.exists(f) else []:
        if line.strip().startswith("B2_BUCKET="):
            return line.split("=", 1)[1].strip()
    sys.exit("STOP: put  B2_BUCKET=<your bucket>  in harvest/archive.local.conf (git-ignored)")


def call(url, token, body=None):
    hdr = {"Authorization": token}
    data = None
    if body is not None:
        hdr["Content-Type"] = "application/json"
        data = json.dumps(body).encode()
    req = urllib.request.Request(url, data=data, headers=hdr, method="POST" if data else "GET")
    try:
        with urllib.request.urlopen(req, timeout=60) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        try:
            j = json.load(e)
        except Exception:
            j = {}
        sys.exit(f"STOP: Backblaze HTTP {e.code} {j.get('code', '')} {j.get('message', '')[:120]}")


def main():
    apply = "--apply" in sys.argv
    bucket = local_bucket()
    print("== 1/4 Backblaze master application key (hidden, used only in this run)")
    kid = getpass.getpass("   master keyID: ").strip()
    akey = getpass.getpass("   master applicationKey: ").strip()
    a = call(f"{API}/b2_authorize_account", "Basic " + base64.b64encode(f"{kid}:{akey}".encode()).decode())
    del akey
    caps = a.get("allowed", {}).get("capabilities", [])
    if not {"writeBucketRetentions", "writeFileRetentions", "listFiles"} <= set(caps):
        sys.exit("STOP: that is not the master key")
    api, tok, acct = a["apiUrl"], a["authorizationToken"], a["accountId"]
    b = call(f"{api}/b2api/v2/b2_list_buckets", tok, {"accountId": acct, "bucketName": bucket})["buckets"]
    if len(b) != 1:
        sys.exit("STOP: bucket not found")
    b = b[0]
    flc = (b.get("fileLockConfiguration") or {}).get("value") or {}
    print(f"   bucket: {b['bucketType']}, object lock {'enabled' if flc.get('isFileLockEnabled') else 'NOT enabled'}, "
          f"current default retention: {json.dumps(flc.get('defaultRetention'))}")

    files, start = [], {}
    while True:
        r = call(f"{api}/b2api/v2/b2_list_file_versions", tok, {"bucketId": b["bucketId"], "maxFileCount": 1000, **start})
        files += [f for f in r["files"] if f.get("action") == "upload"]
        if not r.get("nextFileName"):
            break
        start = {"startFileName": r["nextFileName"], "startFileId": r["nextFileId"]}
    print(f"== 2/4 files archived so far: {len(files)} "
          f"({sum(1 for f in files if f['fileName'].startswith('core/'))} core, {sum(1 for f in files if f['fileName'].startswith('bulk/'))} bulk)")
    if not apply:
        print(f"   would set: bucket default governance {DAYS} days, and lock each of the {len(files)} files "
              f"until {DAYS} days after its upload")
        print("DRY RUN - nothing changed. Run again with --apply")
        return

    print(f"== 3/4 bucket default retention: governance, {DAYS} days")
    call(f"{api}/b2api/v2/b2_update_bucket", tok, {"accountId": acct, "bucketId": b["bucketId"],
         "defaultRetention": {"mode": "governance", "period": {"duration": DAYS, "unit": "days"}}})
    b = call(f"{api}/b2api/v2/b2_list_buckets", tok, {"accountId": acct, "bucketName": bucket})["buckets"][0]
    print(f"   now: {json.dumps(b['fileLockConfiguration']['value']['defaultRetention'])}")

    print(f"== 4/4 lock the {len(files)} existing files")
    n = 0
    for f in files:
        until = f["uploadTimestamp"] + DAYS * 86400 * 1000
        call(f"{api}/b2api/v2/b2_update_file_retention", tok, {"fileName": f["fileName"], "fileId": f["fileId"],
             "fileRetention": {"mode": "governance", "retainUntilTimestamp": until}})
        n += 1
    first = min(f["uploadTimestamp"] for f in files) if files else 0
    print(f"   locked {n} files (governance); the earliest becomes deletable only after "
          f"{_dt.datetime.fromtimestamp(first / 1000 + DAYS * 86400, _dt.timezone.utc):%Y-%m-%d}")
    print("B2 LOCK DONE")


if __name__ == "__main__":
    main()
