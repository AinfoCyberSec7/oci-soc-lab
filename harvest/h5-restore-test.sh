#!/bin/bash
# Research archive, step H-5: prove a day can be restored from BOTH clouds. Run on your Mac:
#   bash harvest/h5-restore-test.sh 2026-11-02
# Put the four downloaded files in ~/soc-restore-test/oci/ and ~/soc-restore-test/b2/ first.
# Decrypted data lives only in a temporary folder that is deleted at the end.
# Malware samples are NEVER decrypted here: only their encrypted package is checked.
set -euo pipefail
D=${1:?usage: $0 YYYY-MM-DD}
R=~/soc-restore-test
ID=~/.soc-archive-key/identity.age
command -v zstd >/dev/null || { echo "STOP: run  brew install zstd  first"; exit 1; }
sha() { shasum -a 256 "$1" | cut -c1-64; }

echo "== 1/4 the four downloaded files"
for c in oci b2; do
  for p in core.tar.age bulk.tar; do
    f=$R/$c/$D.$p
    if [ -f "$f" ]; then echo "   $c/$D.$p  $(wc -c < "$f" | tr -d ' ') bytes"; else echo "   MISSING $f"; exit 1; fi
  done
done

echo "== 2/4 both clouds hold the identical file"
for p in core.tar.age bulk.tar; do
  [ "$(sha "$R/oci/$D.$p")" = "$(sha "$R/b2/$D.$p")" ] && echo "   $p: identical" || { echo "   $p: DIFFERENT"; exit 1; }
done

W=$(mktemp -d); trap 'rm -rf "$W"' EXIT
mkdir -p "$W/core" "$W/bulk" "$W/tty"
echo "== 3/4 decrypt core (asks for your archive passphrase) and check every file against the manifest"
age -d -i "$ID" "$R/oci/$D.core.tar.age" | tar -xf - -C "$W/core"
tar -xf "$R/oci/$D.bulk.tar" -C "$W/bulk"
python3 -I - "$W" <<'PY'
import hashlib, json, os, sys
w = sys.argv[1]
m = json.load(open(f"{w}/core/manifest.json"))
bad = 0
for f in m["files"]:
    p = f"{w}/core/{f['name']}" if os.path.exists(f"{w}/core/{f['name']}") else f"{w}/bulk/{f['name']}"
    ok = os.path.exists(p) and hashlib.sha256(open(p, "rb").read()).hexdigest() == f["sha256"]
    bad += not ok
    print(f"   {f['name']:<22} {'sha256 ok' if ok else 'MISMATCH'}")
c = m["counts"]
print(f"   manifest: day {m['day']}, events {c['events']}, recordings {c['recordings']}, samples new {c['samples_new']}, "
      f"threat-intel {c['threat_intel']}, alerts {c['alerts']}, reports {c['reports']}")
sys.exit(1 if bad else 0)
PY
EV=$(zstd -dc "$W/core/events.json.zst" | wc -l | tr -d ' ')
echo "   events decompressed: $EV lines, first $(zstd -dc "$W/core/events.json.zst" | head -n 1 | grep -oE '"timestamp": ?"[^"]+' | cut -d'"' -f4)"

echo "== 4/4 bulk: recordings decrypted (asks for the passphrase again); samples left encrypted"
if [ -f "$W/bulk/tty.tar.zst.age" ]; then
  age -d -i "$ID" "$W/bulk/tty.tar.zst.age" | zstd -dc | tar -xf - -C "$W/tty"
  n=$(find "$W/tty" -type f ! -name SHA256SUMS | wc -l | tr -d ' ')
  if [ -f "$W/tty/SHA256SUMS" ]; then
    okc=$(cd "$W/tty" && shasum -a 256 -c SHA256SUMS 2>/dev/null | grep -c ': OK$' || true)
    echo "   recordings: $okc of $n match the checksums made on the honeypot $( [ "$okc" = "$n" ] && echo '(intact)' || echo '- CHECK: send me this line')"
  else
    echo "   recordings: $n restored (packed before per-file checksums existed; the package checksum, age and zstd verified them)"
  fi
else echo "   no recordings that day"; fi
if [ -f "$W/bulk/downloads.tar.zst.age" ]; then
  echo "   malware package: present, encrypted, checksum verified above - not opened on this Mac (by design)"
else echo "   no new malware samples that day"; fi
echo "   decrypted copies deleted"
echo "H-5 RESTORE TEST DONE"
