#!/bin/bash
# Research archive, step H-1: measure what a daily harvest will hold. READ-ONLY: changes nothing.
# Run on your Mac from the repo root, with the tunnel up:   bash harvest/h1-measure.sh
# Prints only sizes, counts, dates and tool versions: no IPs, no secrets, no command lines.
cd "$(dirname "$0")/.." || exit 1
LIMIT_GB=20      # OCI Always Free Object Storage (all tiers combined)
YEARS=2          # proposed retention

echo "================ 1. raw Cowrie events on core-arm ================"
OUT1=$(ssh lab-core 'sudo bash -s' <<'EOF'
D=/var/log/honeypot/cowrie
cd "$D" 2>/dev/null || { echo "  missing $D"; exit 0; }
echo "  files: $(ls -1 cowrie.json* | wc -l)   raw size: $(du -cb cowrie.json* | tail -1 | cut -f1 | numfmt --to=iec)"
echo "  name patterns: $(ls -1 cowrie.json* | sed -E 's/[0-9]{4}-[0-9]{2}-[0-9]{2}/<date>/' | sort | uniq -c | awk '{printf "%s x %s  ", $1, $2}')"
DAYS=$(cat cowrie.json* | jq -rR 'fromjson? | .timestamp // empty' | cut -c1-10 | sort | uniq -c)
ND=$(echo "$DAYS" | grep -c .)
echo "  events from $(echo "$DAYS" | head -1 | awk '{print $2}') to $(echo "$DAYS" | tail -1 | awk '{print $2}')  ($ND days with data)"
echo "  events: total $(echo "$DAYS" | awk '{s+=$1} END{print s}'), per day avg $(echo "$DAYS" | awk '{s+=$1} END{printf "%d", s/NR}'), busiest day $(echo "$DAYS" | sort -n | tail -1 | awk '{print $1}')"
RAW=$(du -cb cowrie.json* | tail -1 | cut -f1)
GZ=$(cat cowrie.json* | gzip -6 | wc -c)
if command -v zstd >/dev/null; then ZS=$(cat cowrie.json* | zstd -q -19 -T0 -c | wc -c); else ZS=""; fi
echo "  compressed: gzip $(numfmt --to=iec "$GZ") ($((RAW / (GZ>0?GZ:1)))x)$( [ -n "$ZS" ] && echo ", zstd-19 $(numfmt --to=iec "$ZS") ($((RAW / (ZS>0?ZS:1)))x)")"
B=/var/lib/honeypot-evidence
echo "  locked evidence collections: $(ls -1d $B/*/ 2>/dev/null | wc -l)  ($(du -sh $B 2>/dev/null | cut -f1))"
echo "  disk free: /var $(df -h --output=avail /var | tail -1 | tr -d ' ')"
echo "#M days=$ND"
echo "#M ev=${ZS:-$GZ}"
EOF
)
echo "$OUT1" | grep -v '^#M'

echo "================ 2. session recordings + malware samples on the honeypot ================"
OUT2=$(ssh lab-hp 'sudo bash -s' <<'EOF'
# files are only listed, sized and compressed as a stream: never opened, run or identified here
L=/srv/cowrie/var/lib/cowrie
for d in tty downloads; do
  [ -d "$L/$d" ] || { echo "  $d: missing"; continue; }
  n=$(find "$L/$d" -type f | wc -l); raw=$(du -sb "$L/$d" | cut -f1)
  gz=$(tar -C "$L" -cf - "$d" | gzip -6 | wc -c)
  old=$(find "$L/$d" -type f -printf '%TY-%Tm-%Td\n' | sort | head -1)
  echo "  $d: $n files, raw $(numfmt --to=iec "$raw"), gzip $(numfmt --to=iec "$gz"), oldest ${old:--}"
  echo "#M $d=$gz"
done
echo "  disk free: /srv $(df -h --output=avail /srv | tail -1 | tr -d ' ')"
EOF
)
echo "$OUT2" | grep -v '^#M'

echo "================ 3. what the SIEM and n8n hold (Elastic) ================"
ssh lab-core 'bash -s' <<'EOF'
cd ~/soc-lab/week2/elastic && set -a && . ./.env && set +a
N=$(mktemp); trap 'rm -f "$N"' EXIT; chmod 600 "$N"
printf 'machine %s login elastic password %s\n' "$BIND_IP" "$ELASTIC_PASSWORD" > "$N"
curl -sS --cacert /etc/elastic-agent-certs/ca.crt --netrc-file "$N" \
  "https://$BIND_IP:9200/_cat/indices/.ds-logs-cowrie-*,honeypot-*,.internal.alerts-security*?h=index,docs.count,store.size&expand_wildcards=all&s=index" \
  | awk '{sub(/-[0-9]{4}\.[0-9]{2}\.[0-9]{2}-[0-9]+$/, "-<n>", $1); printf "  %-52s %9s docs  %8s\n", $1, $2, $3}'
EOF

echo "================ 4. tools on core-arm for the harvest ================"
ssh lab-core 'bash -s' <<'EOF'
for t in age zstd jq python3 oci; do
  if command -v $t >/dev/null; then echo "  $t: $($t --version 2>&1 | head -1 | cut -c1-40)"; else echo "  $t: not installed"; fi
done
echo "  OS: $(. /etc/os-release; echo "$PRETTY_NAME")"
EOF

echo "================ 5. projection for the archive ================"
hr() { awk -v b="$1" 'BEGIN{split("B K M G T",u," "); i=1; while (b>=1024 && i<5) {b/=1024; i++} printf (i==1?"%d%s":"%.1f%s"), b, u[i]}'; }   # macOS has no numfmt
M=$(printf '%s\n%s\n' "$OUT1" "$OUT2" | sed -n 's/^#M //p')
eval "$(echo "$M" | grep -E '^[a-z]+=[0-9]+$')"
days=${days:-1}; [ "$days" -ge 1 ] || days=1
now=$(( ${ev:-0} + ${tty:-0} + ${downloads:-0} ))
perday=$(( now / days ))
proj=$(( now + perday * 365 * YEARS ))
echo "  backfill today (all data so far): $(hr $now)"
echo "  average per day: $(hr $perday)   over $YEARS years: $(hr $proj)"
echo "  free limit: ${LIMIT_GB}G  -> uses about $(( proj * 100 / (LIMIT_GB * 1073741824) ))% $( [ $proj -lt $(( LIMIT_GB * 1073741824 * 8 / 10 )) ] && echo '(fits)' || echo '(TOO BIG: needs tighter packing)')"
echo "H-1 MEASURE DONE"
