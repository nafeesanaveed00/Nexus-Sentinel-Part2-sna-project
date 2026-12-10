#!/usr/bin/env bash
# NEXUS SENTINEL endpoint agent - reports real Linux posture to the console.
#   SENTINEL_URL=http://<vm-ip>:4173 SENTINEL_AGENT_KEY=<key> ./scripts/endpoint-agent.sh
# Read-only: it only inspects the host. Cron: */15 * * * * <same command>
set -uo pipefail
: "${SENTINEL_URL:?set SENTINEL_URL}"; : "${SENTINEL_AGENT_KEY:?set SENTINEL_AGENT_KEY}"
. /etc/os-release 2>/dev/null
b() { "$@" >/dev/null 2>&1 && echo true || echo false; }
fw=false
{ command -v ufw >/dev/null && ufw status 2>/dev/null | grep -q "Status: active"; } && fw=true
systemctl is-active --quiet firewalld 2>/dev/null && fw=true
[ "$fw" = false ] && command -v ufw >/dev/null && ! ufw status >/dev/null 2>&1 && fw=null   # needs root to read
av=$(b systemctl is-active --quiet clamav-daemon)
enc=$(lsblk -o TYPE 2>/dev/null | grep -q crypt && echo true || echo false)
au=$(b systemctl is-enabled --quiet unattended-upgrades)
pend=$(apt list --upgradable 2>/dev/null | grep -c upgradable || true)
sec=$(apt list --upgradable 2>/dev/null | grep -c -- "-security" || true)
root=$(grep -Eiq '^\s*PermitRootLogin\s+yes' /etc/ssh/sshd_config 2>/dev/null && echo true || echo false)
ports=$(ss -tlnH 2>/dev/null | awk '{print $4}' | sed 's/.*://' | sort -un | paste -sd, -)
json=$(cat <<J
{"hostname":"$(hostname)","os_name":"${NAME:-Linux}","os_version":"${VERSION_ID:-}","kernel":"$(uname -r)",
"firewall_enabled":$fw,"antivirus_enabled":$av,"disk_encrypted":$enc,"auto_updates_enabled":$au,
"pending_updates":${pend:-0},"security_updates":${sec:-0},"ssh_root_login":$root,"listening_ports":[${ports}],"threats_detected":0}
J
)
curl -fsS -X POST "$SENTINEL_URL/api/sentinel/endpoints/report" -H "Content-Type: application/json" \
  -H "X-Sentinel-Agent-Key: $SENTINEL_AGENT_KEY" -d "$json" && echo
