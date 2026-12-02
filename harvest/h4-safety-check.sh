#!/bin/bash
# Safety check after the honeypot step of H-4. READ-ONLY: changes nothing.
# Run on your Mac from the repo root, with the tunnel up:   bash harvest/h4-safety-check.sh
# Proves the lab still works as before, lists exactly what H-4 added, and finishes the two
# security tests of the honeypot packer. Prints no secrets and no attacker data.
cd "$(dirname "$0")/.." || exit 1

echo "================ A. core-arm: everything that ran before still runs ================"
ssh lab-core 'bash -s' <<'EOF'
cd ~/soc-lab/week2/elastic && set -a && . ./.env && set +a
N=$(mktemp); trap 'rm -f "$N"' EXIT; chmod 600 "$N"
printf 'machine %s login elastic password %s\n' "$BIND_IP" "$ELASTIC_PASSWORD" > "$N"
q() { curl -sS --cacert /etc/elastic-agent-certs/ca.crt --netrc-file "$N" -H 'Content-Type: application/json' "$@"; }
echo "  containers:"; sudo docker ps --format '    {{.Names}}: {{.Status}}' | sort
echo "  hppull log pull ..................... timer $(systemctl is-active hppull.timer), last result $(systemctl show hppull.service -p Result --value)"
L=$(sudo tail -n 1 /var/log/honeypot/cowrie/cowrie.json | grep -oE '"timestamp": ?"[^"]+' | grep -oE '[0-9T:.-]+Z?$')
echo "  newest pulled honeypot event ........ $(( ( $(date +%s) - $(date -d "$L" +%s) ) / 60 )) min ago"
echo "  Elastic cluster ..................... $(q "https://$BIND_IP:9200/_cluster/health" | jq -r .status)"
NEW=$(q "https://$BIND_IP:9200/logs-cowrie-*/_search" -d '{"size":0,"aggs":{"m":{"max":{"field":"@timestamp"}}}}' | jq -r '.aggregations.m.value // 0')
echo "  newest event in Elastic ............. $(( ( $(date +%s%3N) - ${NEW%.*} ) / 60000 )) min ago"
C=$(cd ~/soc-lab/week4/n8n && docker compose ps -q n8n)
echo "  n8n active workflows ................ $(docker exec "$C" n8n list:workflow --active=true 2>/dev/null | grep -vc 'license SDK')"
echo "  listening TCP ports ................. $(sudo ss -tlnH | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\n' ' ')"
echo "  pending service restarts (from earlier OS updates, not from H-4): $(sudo needrestart -b 2>/dev/null | grep -c '^NEEDRESTART-SVC' || true)"
EOF

echo "================ B. core-arm: what H-4 added, and its limits ================"
ssh lab-core 'sudo bash -s' <<'EOF'
echo "  user ................................ $(id socarchive)"
echo "  login shell / password .............. $(getent passwd socarchive | cut -d: -f7) / $(passwd -S socarchive | awk '{print $2}') (L = locked)"
echo "  sudo rights ......................... $(sudo -l -U socarchive 2>/dev/null | grep -q 'may run' && echo 'YES - WRONG' || echo none)"
r() { [ -e "$1" ] || { echo "(no file at this path)"; return; }; sudo -u socarchive test -r "$1" && echo 'CAN READ - WRONG' || echo 'no (good)'; }
echo "  read hppull's SSH key ............... $(r /etc/hppull/id_ed25519)"
echo "  read Elastic passwords (.env) ....... $(r /home/ubuntu/soc-lab/week2/elastic/.env)"
echo "  read n8n secrets .................... $(r /etc/n8n-secrets/encryption-key)"
K=$(find /home/ubuntu/soc-lab/week2/elastic /etc -maxdepth 2 -name 'kibana.secrets.yml' -print -quit 2>/dev/null)
echo "  read Kibana secrets ................. $(r "${K:-/nonexistent}")"
echo "  read the pulled Cowrie logs ......... $(sudo -u socarchive test -r /var/log/honeypot/cowrie/cowrie.json && echo 'yes (needed)' || echo NO)"
echo "  write the pulled Cowrie logs ........ $(sudo -u socarchive test -w /var/log/honeypot/cowrie/cowrie.json && echo 'YES - WRONG' || echo 'no (good)')"
echo "  hppull files changed? ............... $(stat -c '%n %U:%G %a' /etc/hppull /etc/hppull/known_hosts | tr '\n' ' ')"
echo "  known_hosts copy identical .......... $(cmp -s /etc/hppull/known_hosts /etc/soc-archive/ssh/known_hosts && echo yes || echo NO)"
echo "  new files:"; find /etc/soc-archive /var/lib/soc-archive -printf '    %M %u:%g %p\n' 2>/dev/null | sort -k3
EOF

echo "================ C. honeypot: Cowrie and its protection unchanged ================"
ssh lab-hp 'sudo bash -s' <<'EOF'
B=/srv/cowrie/var/lib/cowrie
echo "  Cowrie container .................... $(docker ps --filter name=cowrie --format '{{.Status}}'), restarts $(docker inspect cowrie --format '{{.RestartCount}}')"
L=$(tail -n 1 /srv/cowrie/var/log/cowrie/cowrie.json | grep -oE '"timestamp": ?"[^"]+' | grep -oE '[0-9T:.-]+Z?$')
echo "  newest event written ................ $(( ( $(date +%s) - $(date -d "$L" +%s) ) / 60 )) min ago"
N=$(ls -t "$B/tty" | grep -E '^[0-9a-f]{64}$' | head -n 1)
echo "  newest recording .................... written $(( ( $(date +%s) - $(stat -c %Y "$B/tty/$N") ) / 60 )) min ago, mode $(stat -c '%A %u:%g' "$B/tty/$N")"
echo "  real sshd ........................... $(sshd -T 2>/dev/null | grep -E '^(port|passwordauthentication|permitrootlogin|denyusers) ' | tr '\n' ' ')"
echo "  firewall: block to lab still on ..... $(iptables -S OUTPUT | grep -c REJECT) OUTPUT reject rule(s), $(iptables -S DOCKER-USER 2>/dev/null | grep -c REJECT) DOCKER-USER"
echo "  fail2ban ............................ $(fail2ban-client status sshd 2>/dev/null | awk -F: '/Currently banned/{gsub(/ /,"",$2); print $2}') banned; core-arm banned: $(fail2ban-client status sshd 2>/dev/null | grep -c '10\.10\.1\.129' || true)"
echo "  listening TCP ports ................. $(ss -tlnH | awk '{print $4}' | sed 's/.*://' | sort -un | tr '\n' ' ')"
echo "  archpack ............................ $(id archpack), shell $(getent passwd archpack | cut -d: -f7), password $(passwd -S archpack | awk '{print $2}'), sudo $(sudo -l -U archpack 2>/dev/null | grep -q 'may run' && echo 'YES - WRONG' || echo none)"
echo "  archpack key options ................ $(cut -d' ' -f1 /var/lib/archpack/.ssh/authorized_keys | sed 's/from="[^"]*"/from="core-arm"/')"
echo "  logpull key unchanged ............... $(cut -d' ' -f1 /var/lib/logpull/.ssh/authorized_keys | sed 's/from="[^"]*"/from="core-arm"/')"
echo "  permissions on recordings folder:"; getfacl -cp "$B/tty" 2>/dev/null | sed 's/^/    /'
EOF

echo "================ D. honeypot packer: the two security tests ================"
ssh lab-core 'sudo bash -s' <<'EOF'
S="sudo -u socarchive ssh -i /etc/soc-archive/ssh/id_ed25519 -p 22222 -o IdentitiesOnly=yes -o BatchMode=yes -o StrictHostKeyChecking=yes -o UserKnownHostsFile=/etc/soc-archive/ssh/known_hosts -o ConnectTimeout=15 archpack@10.20.1.15"
echo "  run a shell command (must be denied)  $($S id </dev/null 2>&1 | head -n 1)"
echo "  ask for a shell (must be denied) .... $($S -tt </dev/null 2>&1 | grep -c 'archpack@' | sed 's/^0$/no shell (good)/;s/^[1-9].*/GOT A SHELL - WRONG/')"
echo "  path trick ../../etc/passwd ......... $(echo '../../../etc/passwd' | $S 'pack tty' 2>&1 >/dev/null | head -n 1)"
echo "  empty pack is encrypted ............. $($S 'pack tty' </dev/null 2>/dev/null | head -c 21)"
EOF
echo "H-4 SAFETY CHECK DONE"
