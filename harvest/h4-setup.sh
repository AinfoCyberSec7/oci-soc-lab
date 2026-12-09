#!/bin/bash
# Research archive, step H-4: set up the daily harvest. Run on your Mac from the repo root, tunnel up.
#   bash harvest/h4-setup.sh honeypot     1. honeypot: pack-and-encrypt access to recordings + samples (read-only)
#   bash harvest/h4-setup.sh install      2. core-arm: harvester, keys, config (asks for the Backblaze key, hidden)
#   bash harvest/h4-setup.sh dry DAY      3. build one day and show it - uploads nothing
#   bash harvest/h4-setup.sh one DAY      4. archive one real day to both clouds
#   bash harvest/h4-setup.sh enable       5. daily timer at 00:20 UTC + start the backfill of every day so far
#   bash harvest/h4-setup.sh status       any time: days archived, space used, last run
#   bash harvest/h4-setup.sh update       push changed programs (hp-pack, harvest scripts); keys and config untouched
#   bash harvest/h4-setup.sh aclfix       honeypot timer: packer read access on new owner-only Cowrie files
# Prints no secrets and no attacker data; the Backblaze key goes from your keyboard to core-arm only.
set -euo pipefail
cd "$(dirname "$0")/.." || exit 1
REC_FILE=~/.soc-archive-key/recipient.txt
CORE_IP=10.10.1.129
# private, git-ignored settings (*.conf): the Backblaze bucket name stays out of the public repo
[ -f harvest/archive.local.conf ] && . harvest/archive.local.conf
B2_BUCKET=${B2_BUCKET:-}
check_rec() { grep -qE '^age1[0-9a-z]{58}$' "$REC_FILE" 2>/dev/null || { echo "STOP: $REC_FILE must hold exactly one age public key"; exit 1; }; }
asarch='sudo -u socarchive env HOME=/var/lib/soc-archive OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING=True'
day_arg() { [[ "${1:-}" =~ ^[0-9]{4}-[0-9]{2}-[0-9]{2}$ ]] || { echo "usage: $0 $2 YYYY-MM-DD"; exit 1; }; }
# copy a local file to a root-owned path on a host, atomically, without it ever touching a command line
push() { ssh "$1" "sudo sh -c 'umask 077; cat > \"$2.new\" && chown $3 \"$2.new\" && chmod $4 \"$2.new\" && mv \"$2.new\" \"$2\"'" < "$5"; }

case "${1:-}" in
# ------------------------------------------------------------------------------------------------
honeypot)
  check_rec
  echo "== 1/4 core-arm: harvest user socarchive (uid 20995) with its own SSH key"
  PUB=$(ssh lab-core 'sudo bash -s' <<'EOF'
set -euo pipefail
trap 'echo "   STOPPED at remote line $LINENO (exit $?)" >&2' ERR
getent group socarchive >/dev/null || { getent group 20995 >/dev/null && { echo "STOP: gid 20995 in use" >&2; exit 1; }; groupadd --system --gid 20995 socarchive; }
if ! id socarchive >/dev/null 2>&1; then
  getent passwd 20995 >/dev/null && { echo "STOP: uid 20995 in use" >&2; exit 1; }
  useradd --system --uid 20995 --gid socarchive --home-dir /var/lib/soc-archive --no-create-home --shell /usr/sbin/nologin socarchive
fi
usermod -p '*' -aG hppull socarchive            # hppull group = read the pulled Cowrie logs, nothing else
install -d -o root -g socarchive -m 0750 /etc/soc-archive
install -d -o socarchive -g socarchive -m 0700 /etc/soc-archive/ssh /var/lib/soc-archive
[ -f /etc/soc-archive/ssh/id_ed25519 ] || sudo -u socarchive ssh-keygen -q -t ed25519 -N "" -C "socarchive@core-arm" -f /etc/soc-archive/ssh/id_ed25519
install -o socarchive -g socarchive -m 0644 /etc/hppull/known_hosts /etc/soc-archive/ssh/known_hosts   # same pinned honeypot host key
cat /etc/soc-archive/ssh/id_ed25519.pub
EOF
)
  [[ "$PUB" =~ ^ssh-ed25519\ [A-Za-z0-9+/=]+\ socarchive@core-arm$ ]] || { echo "STOP: unexpected key from core-arm"; exit 1; }
  echo "   key: $(echo "$PUB" | ssh-keygen -lf - | awk '{print $2}')"

  echo "== 2/4 honeypot: archive public key + hp-pack (the only command archpack may run)"
  ssh lab-hp 'sudo install -d -o root -g root -m 0755 /etc/hp-pack'
  push lab-hp /etc/hp-pack/recipient.txt root:root 0644 "$REC_FILE"
  push lab-hp /usr/local/sbin/hp-pack root:root 0755 harvest/hp-pack
  echo "   hp-pack sha256 $(ssh lab-hp 'sha256sum /usr/local/sbin/hp-pack' | cut -c1-16)  (local $(shasum -a 256 harvest/hp-pack | cut -c1-16))"

  echo "== 3/4 honeypot: user archpack, read-only ACLs on recordings + samples, forced command"
  ssh lab-hp "sudo bash -s -- '$CORE_IP' '$PUB'" <<'EOF'
set -euo pipefail
trap 'echo "   STOPPED at remote line $LINENO (exit $?)" >&2' ERR
CORE=$1; PUB=$2; B=/srv/cowrie/var/lib/cowrie
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq </dev/null >/dev/null && NEEDRESTART_MODE=l apt-get install -y -qq age zstd acl </dev/null >/dev/null 2>&1
getent group archpack >/dev/null || groupadd --system archpack
id archpack >/dev/null 2>&1 || useradd --system --create-home --home-dir /var/lib/archpack --shell /bin/sh --gid archpack archpack
usermod -g archpack -G "" -p '*' archpack            # own group only, no password login
for d in /srv/cowrie /srv/cowrie/var /srv/cowrie/var/lib "$B"; do setfacl -m u:archpack:--x "$d"; done
for k in tty downloads; do setfacl -R -m u:archpack:r-X "$B/$k"; setfacl -d -m u:archpack:r-X "$B/$k"; done
install -d -o archpack -g archpack -m 0700 /var/lib/archpack/.ssh
printf 'from="%s",restrict,command="/usr/local/sbin/hp-pack" %s\n' "$CORE" "$PUB" > /var/lib/archpack/.ssh/authorized_keys
chown archpack:archpack /var/lib/archpack/.ssh/authorized_keys; chmod 0600 /var/lib/archpack/.ssh/authorized_keys
f=$(find "$B/tty" -maxdepth 1 -type f -regextype egrep -regex '.*/[0-9a-f]{64}' -print -quit)
echo "   archpack: $(id archpack | cut -d' ' -f1-3)"
echo "   read a recording ......... $(sudo -u archpack test -r "$f" && echo yes || echo NO)"
echo "   write recordings/samples . $(sudo -u archpack test -w "$B/tty" -o -w "$B/downloads" && echo 'YES - WRONG' || echo 'no (good)')"
echo "   read the Cowrie logs ..... $(sudo -u archpack test -r /srv/cowrie/var/log/cowrie/cowrie.json && echo 'YES - WRONG' || echo 'no (good)')"
echo "   tools: age $(age --version), zstd $(zstd -q -V | sed 's/.*v\([0-9.]*\).*/\1/')"
EOF

  echo "== 4/4 tests from core-arm, as socarchive"
  ssh lab-core 'sudo bash -s' <<'EOF'
SSHC="sudo -u socarchive ssh -i /etc/soc-archive/ssh/id_ed25519 -p 22222 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/soc-archive/ssh/known_hosts -o ConnectTimeout=15 archpack@10.20.1.15"
echo "   ping ............................ $($SSHC ping </dev/null 2>&1)"
echo "   run a shell command (denied) .... $($SSHC id </dev/null 2>&1 | head -1)"
echo "   empty pack is encrypted ......... $(printf '' | $SSHC 'pack tty' 2>/dev/null | head -c 21)"
EOF
  echo "HONEYPOT ACCESS DONE" ;;

# ------------------------------------------------------------------------------------------------
install)
  check_rec
  [ -n "$B2_BUCKET" ] || { echo "STOP: put  B2_BUCKET=<your bucket>  in harvest/archive.local.conf (git-ignored)"; exit 1; }
  for f in soc-harvest es_export.py b2_upload.py; do [ -f "harvest/$f" ] || { echo "STOP: harvest/$f missing"; exit 1; }; done
  ssh lab-core 'id socarchive >/dev/null 2>&1' || { echo "STOP: run '$0 honeypot' first"; exit 1; }

  echo "== 1/6 packages on core-arm (age, zstd, Oracle CLI in its own venv) - a few minutes the first time"
  ssh lab-core 'sudo bash -s' <<'EOF'
set -euo pipefail
trap 'echo "   STOPPED at remote line $LINENO (exit $?)" >&2' ERR
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq </dev/null >/dev/null && NEEDRESTART_MODE=l apt-get install -y -qq age zstd python3-venv jq </dev/null >/dev/null 2>&1
install -d -o root -g root -m 0755 /opt/soc-archive /opt/soc-archive/bin
if [ ! -x /opt/soc-archive/venv/bin/oci ]; then
  python3 -m venv /opt/soc-archive/venv
  /opt/soc-archive/venv/bin/pip install -q --disable-pip-version-check oci-cli </dev/null >/dev/null
fi
echo "   age $(age --version), zstd $(zstd -q -V | sed 's/.*v\([0-9.]*\).*/\1/'), oci-cli $(/opt/soc-archive/venv/bin/oci --version)"
EOF

  echo "== 2/6 harvest programs + archive public key"
  for f in soc-harvest es_export.py b2_upload.py; do push lab-core "/opt/soc-archive/bin/$f" root:root 0755 "harvest/$f"; done
  push lab-core /etc/soc-archive/recipient.txt root:socarchive 0640 "$REC_FILE"
  echo "   installed: $(ssh lab-core 'cd /opt/soc-archive/bin && sha256sum soc-harvest es_export.py b2_upload.py' | awk '{printf "%s %s  ", $2, substr($1,1,12)}')"

  echo "== 3/6 Backblaze upload-only key (typed here, hidden, sent straight to core-arm)"
  if ssh lab-core 'sudo test -s /etc/soc-archive/b2.key' && [ "${REKEY:-0}" != 1 ]; then
    echo "   already stored - kept (REKEY=1 to replace)"
  else
    printf '   keyID (hidden): '; read -rs K1; echo
    printf '   applicationKey (hidden): '; read -rs K2; echo
    [[ "$K1" =~ ^[0-9A-Za-z]{12,40}$ && "$K2" =~ ^[0-9A-Za-z/+]{20,64}$ ]] || { unset K1 K2; echo "STOP: that does not look like a B2 keyID + applicationKey"; exit 1; }
    printf '%s\n%s\n' "$K1" "$K2" | ssh lab-core "sudo sh -c 'umask 077; cat > /etc/soc-archive/b2.key.new && chown root:socarchive /etc/soc-archive/b2.key.new && chmod 0640 /etc/soc-archive/b2.key.new && mv /etc/soc-archive/b2.key.new /etc/soc-archive/b2.key'"
    unset K1 K2; echo "   stored (root:socarchive 0640), not printed"
  fi

  echo "== 4/6 Elastic: the harvest's own read-only API key"
  ssh lab-core 'bash -s' <<'EOF'
set -euo pipefail
trap 'echo "   STOPPED at remote line $LINENO (exit $?)" >&2' ERR
cd ~/soc-lab/week2/elastic && set -a && . ./.env && set +a
T=$(mktemp -d); trap 'rm -rf "$T"' EXIT; chmod 700 "$T"
printf 'machine %s login elastic password %s\n' "$BIND_IP" "$ELASTIC_PASSWORD" > "$T/n"
es() { curl -sS --cacert /etc/elastic-agent-certs/ca.crt --netrc-file "$T/n" -H 'Content-Type: application/json' "$@"; }
if sudo test -s /etc/soc-archive/es-api-key; then echo "   already stored - kept"; else
cat > "$T/k.json" <<'J'
{"name":"soc-archive-harvest","expiration":"365d",
 "metadata":{"purpose":"daily research archive export (read only)","managed_by":"harvest/h4-setup.sh"},
 "role_descriptors":{"soc_archive":{"cluster":[],"indices":[
  {"names":["honeypot-ti","honeypot-reports",".alerts-security.alerts-*"],"privileges":["read"]}]}}}
J
  es -X POST "https://$BIND_IP:9200/_security/api_key" -d @"$T/k.json" > "$T/k.out"
  jq -e .encoded "$T/k.out" >/dev/null || { echo "   FAILED: $(jq -c '{e: .error.type}' "$T/k.out")"; exit 1; }
  jq -r .encoded "$T/k.out" | sudo sh -c 'umask 077; cat > /etc/soc-archive/es-api-key.new && chown root:socarchive /etc/soc-archive/es-api-key.new && chmod 0640 /etc/soc-archive/es-api-key.new && mv /etc/soc-archive/es-api-key.new /etc/soc-archive/es-api-key'
  echo "   created \"soc-archive-harvest\", expires $(date -u -d "@$(( $(jq -r .expiration "$T/k.out") / 1000 ))" +%F), stored root:socarchive 0640, not printed"
fi
EOF

  echo "== 5/6 config (Oracle namespace read with core-arm's own identity - no key on disk)"
  ssh lab-core "sudo bash -s -- '$B2_BUCKET'" <<EOF
set -euo pipefail
trap 'echo "   STOPPED at remote line \$LINENO (exit \$?)" >&2' ERR
NS=\$($asarch /opt/soc-archive/venv/bin/oci os ns get --auth instance_principal 2>/dev/null | jq -r '.data // empty' || true)
[ -n "\$NS" ] || { echo "   STOP: core-arm's Oracle identity does not work yet (a new policy can take a few minutes - run install again)"; exit 1; }
cat > /etc/soc-archive/harvest.conf.new <<C
# written by harvest/h4-setup.sh install - not secret
ES_URL=https://$CORE_IP:9200
OCI_NAMESPACE=\$NS
OCI_BUCKET=soc-research-archive
OCI_CAP=4294967296
B2_BUCKET=\$1
B2_CAP=10200547328
CORE_RESERVE=536870912
FIRST_DAY=2026-11-02
HP_IP=10.20.1.15
HP_PORT=22222
C
chown root:socarchive /etc/soc-archive/harvest.conf.new; chmod 0640 /etc/soc-archive/harvest.conf.new
mv /etc/soc-archive/harvest.conf.new /etc/soc-archive/harvest.conf
echo "   caps: Oracle 4 GB, Backblaze 9.5 GB (bulk stops 0.5 GB earlier so core always fits); first day 2026-11-02"
EOF

  echo "== 6/6 checks as socarchive (nothing is uploaded)"
  ssh lab-core "sudo bash -s" <<EOF
. /etc/soc-archive/harvest.conf
O="$asarch /opt/soc-archive/venv/bin/oci"
echo "   Oracle: list archive (allowed) ...... \$(\$O os object list --auth instance_principal -ns \$OCI_NAMESPACE -bn \$OCI_BUCKET --limit 5 >/dev/null 2>&1 && echo ok || echo FAILED)"
echo "   Oracle: read bucket settings (denied)  \$(\$O os bucket get --auth instance_principal -ns \$OCI_NAMESPACE -bn \$OCI_BUCKET >/dev/null 2>&1 && echo 'ALLOWED - WRONG' || echo 'denied (good)')"
echo "   Backblaze key ....................... \$($asarch python3 /opt/soc-archive/bin/b2_upload.py check 2>&1 | tr '\n' ' ')"
echo "   Elastic: \$FIRST_DAY threat-intel / alerts  \$($asarch python3 /opt/soc-archive/bin/es_export.py honeypot-ti last_checked \$FIRST_DAY | wc -l) / \$($asarch python3 /opt/soc-archive/bin/es_export.py .alerts-security.alerts-default @timestamp \$FIRST_DAY | wc -l)"
echo "   Elastic: raw events with this key ... \$(curl -s -o /dev/null -w '%{http_code}' --cacert /etc/elastic-agent-certs/ca.crt -K <(printf 'header = "Authorization: ApiKey %s"\n' "\$(cat /etc/soc-archive/es-api-key)") "\$ES_URL/logs-cowrie-default/_count") (expect 403: the harvest reads raw events from disk)"
echo "   Cowrie logs readable ................ \$(sudo -u socarchive test -r /var/log/honeypot/cowrie/cowrie.json && echo yes || echo NO)"
echo "   honeypot packer ..................... \$(sudo -u socarchive ssh -i /etc/soc-archive/ssh/id_ed25519 -p 22222 -o IdentitiesOnly=yes -o BatchMode=yes -o UserKnownHostsFile=/etc/soc-archive/ssh/known_hosts archpack@10.20.1.15 ping </dev/null 2>&1)"
echo "   secrets: \$(stat -c '%n %U:%G %a' /etc/soc-archive/b2.key /etc/soc-archive/es-api-key | sed 's#/etc/soc-archive/##' | tr '\n' ' ')"
EOF
  echo "INSTALL DONE" ;;

# ------------------------------------------------------------------------------------------------
update)   # push changed programs only (hp-pack to the honeypot, harvest programs to core-arm); keys/config untouched
  push lab-hp /usr/local/sbin/hp-pack root:root 0755 harvest/hp-pack
  for f in soc-harvest es_export.py b2_upload.py; do push lab-core "/opt/soc-archive/bin/$f" root:root 0755 "harvest/$f"; done
  echo "   honeypot hp-pack  $(ssh lab-hp 'sha256sum /usr/local/sbin/hp-pack' | cut -c1-16)  (local $(shasum -a 256 harvest/hp-pack | cut -c1-16))"
  echo "   core-arm          $(ssh lab-core 'cd /opt/soc-archive/bin && sha256sum soc-harvest es_export.py b2_upload.py' | awk '{printf "%s %s  ", $2, substr($1,1,16)}')"
  echo "UPDATE DONE" ;;
aclfix)   # honeypot: Cowrie creates some samples owner-only (0600); a root job grants the packer READ on them
  ssh lab-hp 'sudo bash -s' <<'EOF'
set -euo pipefail
trap 'echo "   STOPPED at remote line $LINENO (exit $?)" >&2' ERR
cd /    # checks below run as archpack, which cannot enter the login user's home
cat > /etc/systemd/system/hp-pack-acl.service <<'U'
[Unit]
Description=Let the archive packer read new Cowrie recordings and samples (read-only, packer account only)
[Service]
Type=oneshot
ExecStart=/usr/bin/find /srv/cowrie/var/lib/cowrie/tty /srv/cowrie/var/lib/cowrie/downloads -maxdepth 1 -type f -regextype egrep -regex .*/[0-9a-f]{64} ! -perm -040 -exec /usr/bin/setfacl -m u:archpack:r,m::r {} +
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/srv/cowrie/var/lib/cowrie/tty /srv/cowrie/var/lib/cowrie/downloads
ProtectHome=yes
PrivateTmp=yes
PrivateNetwork=yes
CapabilityBoundingSet=CAP_FOWNER CAP_DAC_READ_SEARCH
U
cat > /etc/systemd/system/hp-pack-acl.timer <<'U'
[Unit]
Description=Every 10 minutes: packer read access on new Cowrie files
[Timer]
OnBootSec=2min
OnCalendar=*:0/10
Persistent=true
[Install]
WantedBy=timers.target
U
systemctl daemon-reload
systemctl enable --now hp-pack-acl.timer >/dev/null
systemctl start hp-pack-acl.service
B=/srv/cowrie/var/lib/cowrie
for k in tty downloads; do
  n=$(find $B/$k -maxdepth 1 -type f -regextype egrep -regex '.*/[0-9a-f]{64}' | wc -l)
  bad=$(sudo -u archpack find $B/$k -maxdepth 1 -type f -regextype egrep -regex '.*/[0-9a-f]{64}' ! -readable 2>/dev/null | wc -l)
  echo "   $k: $n files, NOT readable by the packer: $bad"
done
echo "   others still locked out of recordings folder: $(getfacl -cp $B/tty | grep -c '^other::---')"
echo "   timer: $(systemctl is-active hp-pack-acl.timer), last run $(systemctl show hp-pack-acl.service -p Result --value)"
EOF
  echo "ACLFIX DONE" ;;
dry) day_arg "${2:-}" dry; ssh lab-core "$asarch /opt/soc-archive/bin/soc-harvest dry $2" ;;
one) day_arg "${2:-}" one; ssh lab-core "$asarch /opt/soc-archive/bin/soc-harvest one $2" ;;

# ------------------------------------------------------------------------------------------------
enable)
  ssh lab-core 'sudo bash -s' <<'EOF'
set -euo pipefail
trap 'echo "   STOPPED at remote line $LINENO (exit $?)" >&2' ERR
cat > /etc/systemd/system/soc-harvest.service <<'U'
[Unit]
Description=Daily research archive (encrypted, write-only upload to Oracle + Backblaze)
After=network-online.target
Wants=network-online.target
[Service]
Type=oneshot
User=socarchive
Group=socarchive
SupplementaryGroups=hppull
Environment=HOME=/var/lib/soc-archive OCI_CLI_SUPPRESS_FILE_PERMISSIONS_WARNING=True
ExecStart=/opt/soc-archive/bin/soc-harvest run
TimeoutStartSec=6h
# low priority: Elastic, n8n and other apps always come first
Nice=19
IOSchedulingClass=idle
CPUQuota=50%
MemoryMax=512M
# sandbox
NoNewPrivileges=yes
ProtectSystem=strict
ReadWritePaths=/var/lib/soc-archive
ProtectHome=yes
PrivateTmp=yes
PrivateDevices=yes
CapabilityBoundingSet=
RestrictSUIDSGID=yes
U
cat > /etc/systemd/system/soc-harvest.timer <<'U'
[Unit]
Description=Research archive harvest every day at 00:20 UTC
[Timer]
OnCalendar=*-*-* 00:20:00 UTC
Persistent=true
[Install]
WantedBy=timers.target
U
systemctl daemon-reload
systemctl enable --now soc-harvest.timer >/dev/null
systemctl start --no-block soc-harvest.service
echo "   timer: $(systemctl is-active soc-harvest.timer), next run $(systemctl show soc-harvest.timer -p NextElapseUSecRealtime --value)"
echo "   backfill started in the background (every day since 2026-11-02, oldest first)"
EOF
  echo "   follow it with:  bash harvest/h4-setup.sh status"
  echo "ENABLE DONE" ;;

status)
  ssh lab-core "sudo bash -s" <<EOF
echo "== service: \$(systemctl show soc-harvest.service -p ActiveState --value) / last result \$(systemctl show soc-harvest.service -p Result --value)   timer next: \$(systemctl show soc-harvest.timer -p NextElapseUSecRealtime --value 2>/dev/null)"
$asarch /opt/soc-archive/bin/soc-harvest status | sed 's/^/   /'
echo "== last log lines"
journalctl -u soc-harvest.service -n 12 --no-pager -o cat 2>/dev/null | sed 's/^/   /'
EOF
  ;;
*) sed -n '2,9p' "$0"; exit 1 ;;
esac
