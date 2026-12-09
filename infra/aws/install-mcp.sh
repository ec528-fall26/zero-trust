#!/usr/bin/env bash
set -euo pipefail

agent_uuid=${1:-}
case "$agent_uuid" in
  ????????-????-????-????-????????????) ;;
  *) echo "a Keylime agent UUID is required" >&2; exit 64 ;;
esac
require_fresh_attestation=${2:-0}
case "$require_fresh_attestation" in
  0|1) ;;
  *) echo "fresh attestation must be 0 or 1" >&2; exit 64 ;;
esac

permit_public_base64=${3:-}
case "$permit_public_base64" in
  ''|*[!A-Za-z0-9+/=]*) echo "a base64 launch-permit public key is required" >&2; exit 64 ;;
esac

approvers_policy_base64=${4:-}
case "$approvers_policy_base64" in
  ''|*[!A-Za-z0-9+/=]*) echo "a base64 node approver policy is required" >&2; exit 64 ;;
esac

for _attempt in $(seq 1 120); do
  bootstrap_state=$(cat /var/lib/ec528-bootstrap-result 2>/dev/null || true)
  case "$bootstrap_state" in keylime-bootstrap-pending|keylime-ready) break ;; esac
  sleep 5
done
case "${bootstrap_state:-}" in keylime-bootstrap-pending|keylime-ready) ;; *)
  echo "Keylime bootstrap staging did not become ready" >&2
  exit 75
esac

cd /opt/ec528-zero-trust
npm ci --omit=dev --ignore-scripts
attestation_max_age=$(node -e \
  'const p=require("./config/security-parameters.json"); process.stdout.write(String(p.attestation_max_age_sec))')
fresh_attestation_timeout=$(node -e \
  'const p=require("./config/security-parameters.json"); process.stdout.write(String(p.fresh_attestation_timeout_sec))')
id ec528-mcp >/dev/null 2>&1 || \
  useradd --system --home-dir /nonexistent --shell /sbin/nologin ec528-mcp
# The uploaded archive can preserve restrictive modes from the developer's
# machine.  Give only the MCP service group read/traverse access; retain root
# ownership and never grant group or other write access.
chown -R root:ec528-mcp /opt/ec528-zero-trust
chmod -R u=rwX,g=rX,o= /opt/ec528-zero-trust
umask 077
openssl rand -hex 32 > /etc/ec528-keylime-mcp-token
chown root:ec528-mcp /etc/ec528-keylime-mcp-token
chmod 0640 /etc/ec528-keylime-mcp-token
printf %s "$permit_public_base64" | base64 --decode > /etc/ec528-permit-public-key.pem
chown root:ec528-mcp /etc/ec528-permit-public-key.pem
chmod 0640 /etc/ec528-permit-public-key.pem
# Public keys of the approvers whose signatures the node accepts.  Checked
# here with the node's own validator so a bad policy fails the install.
printf %s "$approvers_policy_base64" | base64 --decode > /etc/ec528-node-approvers.json
node --input-type=module -e '
import { readFileSync } from "node:fs";
import { validateNodeApproverPolicy } from "/opt/ec528-zero-trust/src/keylime_mcp/approval_check.mjs";
validateNodeApproverPolicy(JSON.parse(readFileSync("/etc/ec528-node-approvers.json", "utf8")));
'
chown root:ec528-mcp /etc/ec528-node-approvers.json
chmod 0640 /etc/ec528-node-approvers.json

# The MCP runs with NoNewPrivileges=true, so it cannot use sudo.  Instead a
# root-owned helper answers on a socket that only the ec528-mcp group can open.
# Each connection runs the fixed status script once and returns its JSON.
rm -f /usr/local/bin/ec528-keylime-status-sudo /etc/sudoers.d/ec528-keylime-mcp
cat > /etc/systemd/system/ec528-keylime-status.socket <<'UNIT'
[Unit]
Description=EC528 Keylime status helper socket

[Socket]
ListenStream=/run/ec528/keylime-status.sock
SocketUser=root
SocketGroup=ec528-mcp
SocketMode=0660
DirectoryMode=0755
Accept=yes
MaxConnections=8

[Install]
WantedBy=sockets.target
UNIT

cat > /etc/systemd/system/ec528-keylime-status@.service <<'UNIT'
[Unit]
Description=EC528 Keylime status helper (one request)

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/ec528-keylime-status
StandardInput=null
StandardOutput=socket
StandardError=journal
TimeoutStartSec=20
PrivateTmp=true
UNIT

cat > /etc/systemd/system/ec528-keylime-bootstrap.socket <<'UNIT'
[Unit]
Description=EC528 quorum-controlled Keylime tenant bootstrap socket

[Socket]
ListenStream=/run/ec528/keylime-bootstrap.sock
SocketUser=root
SocketGroup=ec528-mcp
SocketMode=0660
DirectoryMode=0755
Accept=yes
MaxConnections=1

[Install]
WantedBy=sockets.target
UNIT

cat > /etc/systemd/system/ec528-keylime-bootstrap@.service <<'UNIT'
[Unit]
Description=EC528 quorum-controlled Keylime tenant bootstrap

[Service]
Type=oneshot
ExecStart=/usr/local/libexec/ec528-keylime-bootstrap
StandardInput=socket
StandardOutput=socket
StandardError=journal
TimeoutStartSec=240
PrivateTmp=true
NoNewPrivileges=true
UNIT

cat > /etc/systemd/system/ec528-keylime-mcp.service <<SERVICE
[Unit]
Description=EC528 Keylime MCP backend
After=network-online.target keylime_agent.service ec528-keylime-status.socket
Wants=network-online.target
Requires=ec528-keylime-status.socket
Requires=ec528-keylime-bootstrap.socket

[Service]
Type=simple
User=ec528-mcp
Group=ec528-mcp
Environment=KEYLIME_MCP_TOKEN_FILE=/etc/ec528-keylime-mcp-token
Environment=KEYLIME_PERMIT_PUBLIC_KEY_FILE=/etc/ec528-permit-public-key.pem
Environment=KEYLIME_APPROVERS_FILE=/etc/ec528-node-approvers.json
Environment=KEYLIME_LAUNCH_LEDGER_DIR=/var/lib/ec528-launch-ledger
Environment=KEYLIME_STATUS_SOCKET=/run/ec528/keylime-status.sock
Environment=KEYLIME_BOOTSTRAP_SOCKET=/run/ec528/keylime-bootstrap.sock
Environment=KEYLIME_WORKLOAD_ARTIFACT=/opt/ec528/workloads/checksum.sh
Environment=KEYLIME_WORKLOAD_INPUT=/opt/ec528/inputs/demo-payload.txt
Environment=KEYLIME_TARGET=aws-keylime-demo-01
Environment=KEYLIME_AGENT_ID=$agent_uuid
Environment=KEYLIME_POLICY_VERSION=demo-2.1
Environment=KEYLIME_MAX_ATTESTATION_AGE_SECONDS=$attestation_max_age
Environment=KEYLIME_REQUIRE_FRESH_ATTESTATION=$require_fresh_attestation
Environment=KEYLIME_FRESH_ATTESTATION_TIMEOUT_SECONDS=$fresh_attestation_timeout
ExecStart=/usr/bin/node /opt/ec528-zero-trust/src/keylime_mcp/server.mjs
Restart=on-failure
NoNewPrivileges=true
PrivateTmp=true
ProtectSystem=strict
StateDirectory=ec528-launch-ledger
StateDirectoryMode=0700
ProtectHome=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX

[Install]
WantedBy=multi-user.target
SERVICE

systemctl daemon-reload
systemctl enable --now ec528-keylime-status.socket
systemctl enable --now ec528-keylime-bootstrap.socket
systemctl enable ec528-keylime-mcp
# restart, not enable --now: on a reinstall the service is already running and
# would otherwise keep the old code, token, permit key and approver keys.
systemctl restart ec528-keylime-mcp

healthy=false
for _attempt in $(seq 1 30); do
  if curl --fail --silent --max-time 2 http://127.0.0.1:3000/healthz >/dev/null; then
    healthy=true
    break
  fi
  sleep 1
done
if [ "$healthy" != true ]; then
  echo "Keylime MCP did not become healthy" >&2
  journalctl -u ec528-keylime-mcp -n 50 --no-pager >&2 || true
  exit 75
fi

# Exercise the status path the MCP uses, as the MCP user, so a broken helper
# fails the install instead of the first demo request.
if [ "$bootstrap_state" = keylime-ready ] && ! runuser -u ec528-mcp -- /usr/bin/python3 -I -c '
import json, socket, sys
s = socket.socket(socket.AF_UNIX)
s.settimeout(20)
s.connect("/run/ec528/keylime-status.sock")
data = b""
while True:
    chunk = s.recv(65536)
    if not chunk:
        break
    data += chunk
status = json.loads(data)
if status.get("agent_id") != sys.argv[1]:
    raise SystemExit("status helper returned another agent")
print(status["results"].get("attestation_status"))
' "$agent_uuid"; then
  echo "Keylime status helper check failed" >&2
  journalctl -u 'ec528-keylime-status@*' -n 50 --no-pager >&2 || true
  exit 75
fi
