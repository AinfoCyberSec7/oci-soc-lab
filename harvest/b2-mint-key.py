#!/usr/bin/env python3
"""Replace the Backblaze key on core-arm with a truly upload-only key. Run on your Mac:
    python3 -I harvest/b2-mint-key.py

Why: the web console's "Write Only" key also allows deleting files, bypassing governance
locks and changing bucket settings. The B2 API can create a key with ONLY "writeFiles".

What it does (nothing secret is printed, nothing is saved on the Mac):
  1. asks for your Backblaze MASTER application key (hidden) - used only in this run, in memory
  2. creates key "core-arm-writefiles": the archive bucket only, capability writeFiles only
  3. sends it straight to core-arm (root-only file) and proves it works from there
  4. only then deletes the over-broad "core-arm-upload" key
"""
import base64
import getpass
import json
import subprocess
import sys
import urllib.error
import urllib.request

def local_bucket():
    # private, git-ignored settings file next to this script: B2_BUCKET=<bucket name>
    import os
    f = os.path.join(os.path.dirname(os.path.abspath(__file__)), "archive.local.conf")
    for line in open(f) if os.path.exists(f) else []:
        if line.strip().startswith("B2_BUCKET="):
            return line.split("=", 1)[1].strip()
    sys.exit("STOP: put  B2_BUCKET=<your bucket>  in harvest/archive.local.conf (git-ignored)")


BUCKET = None
NEW_NAME = "core-arm-writefiles"
OLD_NAME = "core-arm-upload"
API = "https://api.backblazeb2.com/b2api/v2"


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
            code = json.load(e).get("code", "")
        except Exception:
            code = ""
        sys.exit(f"STOP: Backblaze HTTP {e.code} {code}")


def core(cmd, data=None):
    return subprocess.run(["ssh", "lab-core", cmd], input=data, capture_output=True, timeout=120)


def main():
    global BUCKET
    BUCKET = local_bucket()
    print("== 1/4 Backblaze master application key (from your password manager; hidden, never stored)")
    kid = getpass.getpass("   master keyID: ").strip()
    akey = getpass.getpass("   master applicationKey: ").strip()
    basic = "Basic " + base64.b64encode(f"{kid}:{akey}".encode()).decode()
    del akey
    a = call(f"{API}/b2_authorize_account", basic)
    if "writeKeys" not in a.get("allowed", {}).get("capabilities", []):
        sys.exit("STOP: that is not the master key (it cannot create keys)")
    api, tok, acct = a["apiUrl"], a["authorizationToken"], a["accountId"]
    b = call(f"{api}/b2api/v2/b2_list_buckets", tok, {"accountId": acct, "bucketName": BUCKET})["buckets"]
    if len(b) != 1:
        sys.exit(f"STOP: bucket {BUCKET} not found")
    b = b[0]
    lock = (b.get("fileLockConfiguration") or {}).get("value", {}).get("isFileLockEnabled")
    print(f"   bucket {BUCKET}: {b['bucketType']}, object lock {'enabled' if lock else 'NOT enabled'}")
    if b["bucketType"] != "allPrivate" or not lock:
        sys.exit("STOP: bucket must be private with object lock")

    print(f"== 2/4 create {NEW_NAME}: this bucket only, writeFiles only")
    k = call(f"{api}/b2api/v2/b2_create_key", tok,
             {"accountId": acct, "capabilities": ["writeFiles"], "keyName": NEW_NAME, "bucketId": b["bucketId"]})
    print(f"   created, capabilities: {' '.join(k['capabilities'])}")

    print("== 3/4 install on core-arm and prove it (as socarchive)")
    secret = f"{k['applicationKeyId']}\n{k['applicationKey']}\n".encode()
    r = core("sudo sh -c 'umask 077; cat > /etc/soc-archive/b2.key.new && chown root:socarchive /etc/soc-archive/b2.key.new "
             "&& chmod 0640 /etc/soc-archive/b2.key.new && mv /etc/soc-archive/b2.key.new /etc/soc-archive/b2.key'", secret)
    del secret, k
    if r.returncode != 0:
        sys.exit("STOP: could not write the key on core-arm (is the tunnel up?) - old key left in place on Backblaze")
    r = core("sudo -u socarchive env HOME=/var/lib/soc-archive python3 /opt/soc-archive/bin/b2_upload.py check")
    out = r.stdout.decode().strip()
    print("   " + out.replace("\n", "\n   "))
    if r.returncode != 0 or "write-only (good)" not in out:
        sys.exit("STOP: new key not verified - old key NOT deleted; send me this output")

    print(f"== 4/4 delete the over-broad {OLD_NAME} key")
    keys = call(f"{api}/b2api/v2/b2_list_keys", tok, {"accountId": acct, "maxKeyCount": 1000})["keys"]
    old = [x for x in keys if x["keyName"] == OLD_NAME]
    for x in old:
        call(f"{api}/b2api/v2/b2_delete_key", tok, {"applicationKeyId": x["applicationKeyId"]})
    print(f"   deleted {len(old)} key(s) named {OLD_NAME}")
    left = sorted(x["keyName"] for x in call(f"{api}/b2api/v2/b2_list_keys", tok,
                                             {"accountId": acct, "maxKeyCount": 1000})["keys"])
    print(f"   application keys now: {', '.join(left) or '(none besides master)'}")
    print("B2 KEY REPLACED")


if __name__ == "__main__":
    main()
