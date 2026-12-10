#!/usr/bin/env bash
# ==============================================================================
# NEXUS SENTINEL - real Samba AD Domain Controller in Docker (lab use).
#
#   sudo ./scripts/setup-samba-dc-docker.sh          # build, provision, start, connect SENTINEL
#   sudo ./scripts/setup-samba-dc-docker.sh --remove # stop and delete the DC (keeps nothing)
#
# Domain: corp.example.test (NetBIOS CORP), DC hostname dc1.
# Ports are published on 127.0.0.1 only (53, 88, 389, 445, 636), so nothing is exposed to the LAN.
# The container runs --privileged because Samba AD needs extended attributes/ACLs on its database.
# Seeds OUs IT/HR/Finance/Management, matching security groups, and three demo users.
# ==============================================================================
set -euo pipefail
[[ $EUID -eq 0 ]] || { echo "Run with sudo: sudo $0"; exit 1; }
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
NAME=nexus-samba-dc
IMAGE=nexus-samba-dc:24.04
VOL=nexus-samba-dc-data
OWNER="${SUDO_USER:-$(stat -c %U "$ROOT")}"

if [[ "${1:-}" == "--remove" ]]; then
  docker rm -f "$NAME" 2>/dev/null || true
  docker volume rm "$VOL" 2>/dev/null || true
  echo "Samba DC container and data removed."
  exit 0
fi

command -v docker >/dev/null || { echo "Docker is not installed."; exit 1; }
for p in 53 88 389 445 636; do
  if ss -tlnH "sport = :$p" 2>/dev/null | grep -q "127.0.0.1:$p\|0.0.0.0:$p\|\*:$p"; then
    docker ps --format '{{.Names}}' | grep -qx "$NAME" || { echo "Port $p is already in use on 127.0.0.1. Stop that service first."; exit 1; }
  fi
done

BUILD="$(mktemp -d)"
cat >"$BUILD/Dockerfile" <<'DOCKER'
FROM ubuntu:24.04
ENV DEBIAN_FRONTEND=noninteractive
RUN apt-get update && apt-get install -y --no-install-recommends samba samba-ad-dc samba-ad-provision krb5-user winbind smbclient ldb-tools ca-certificates \
    && rm -rf /var/lib/apt/lists/* && mv /etc/samba/smb.conf /etc/samba/smb.conf.dist
COPY entrypoint.sh /entrypoint.sh
RUN chmod +x /entrypoint.sh
EXPOSE 53 88 389 445 636
ENTRYPOINT ["/entrypoint.sh"]
DOCKER
cat >"$BUILD/entrypoint.sh" <<'ENTRY'
#!/bin/bash
set -e
if [ ! -f /var/lib/samba/private/sam.ldb ]; then
  rm -f /etc/samba/smb.conf
  samba-tool domain provision --use-rfc2307 --realm=CORP.EXAMPLE.TEST --domain=CORP --server-role=dc \
    --dns-backend=SAMBA_INTERNAL --adminpass="$ADMIN_PASS" --option="dns forwarder = 8.8.8.8"
  cp /etc/samba/smb.conf /var/lib/samba/smb.conf.saved
  BASE="DC=corp,DC=example,DC=test"
  for ou in IT HR Finance Management; do samba-tool ou create "OU=$ou,$BASE" || true; done
  samba-tool group add IT_Admins --groupou="OU=IT" || true
  samba-tool group add HR_Staff --groupou="OU=HR" || true
  samba-tool group add Finance_Staff --groupou="OU=Finance" || true
  samba-tool user create a.khan "$DEMO_PASS" --given-name=Ali --surname=Khan --userou="OU=IT" --department=IT --mail-address=a.khan@corp.example.test || true
  samba-tool user create s.ali "$DEMO_PASS" --given-name=Sara --surname=Ali --userou="OU=HR" --department=HR --mail-address=s.ali@corp.example.test || true
  samba-tool user create z.ahmed "$DEMO_PASS" --given-name=Zain --surname=Ahmed --userou="OU=Finance" --department=Finance --mail-address=z.ahmed@corp.example.test || true
  samba-tool group addmembers IT_Admins a.khan || true
  samba-tool group addmembers HR_Staff s.ali || true
  samba-tool group addmembers Finance_Staff z.ahmed || true
  samba-tool domain passwordsettings set --min-pwd-length=12 --account-lockout-threshold=5 || true
else
  cp /var/lib/samba/smb.conf.saved /etc/samba/smb.conf
fi
exec samba -i --debug-stdout
ENTRY

echo "==> Building image (official ubuntu:24.04 + Samba from Ubuntu archive)"
docker build -q -t "$IMAGE" "$BUILD" >/dev/null
rm -rf "$BUILD"

ADMIN_PASS=""
if ! docker volume inspect "$VOL" >/dev/null 2>&1; then
  ADMIN_PASS="Sn$(openssl rand -hex 6)!Ad9"
  DEMO_PASS="Demo$(openssl rand -hex 4)!x7"
fi
docker rm -f "$NAME" >/dev/null 2>&1 || true
echo "==> Starting DC container"
docker run -d --name "$NAME" --hostname dc1 --privileged --restart unless-stopped \
  -e ADMIN_PASS="${ADMIN_PASS:-unused}" -e DEMO_PASS="${DEMO_PASS:-unused}" \
  -v "$VOL":/var/lib/samba \
  -p 127.0.0.1:53:53/tcp -p 127.0.0.1:53:53/udp -p 127.0.0.1:88:88 -p 127.0.0.1:389:389 -p 127.0.0.1:445:445 -p 127.0.0.1:636:636 \
  "$IMAGE" >/dev/null

# Docker's port proxy accepts connections even if Samba is down, so query RootDSE inside the container.
dc_ready() { docker exec "$NAME" ldbsearch -H ldap://127.0.0.1 -s base -b "" defaultNamingContext 2>/dev/null | grep -q "defaultNamingContext: DC=corp"; }
echo -n "==> Waiting for the domain controller"
for _ in $(seq 1 90); do
  dc_ready && break
  [[ "$(docker inspect -f '{{.State.Restarting}}' "$NAME")" == "true" ]] && { echo; docker logs --tail 15 "$NAME"; echo "DC failed to start."; exit 1; }
  echo -n "."; sleep 2
done
echo
dc_ready || { echo "DC did not start; see: sudo docker logs $NAME"; exit 1; }

if [[ -n "$ADMIN_PASS" ]]; then
  echo "==> Connecting NEXUS SENTINEL to the DC (Live mode, LDAPS)"
  ( cd "$ROOT/backend" && sudo -u "$OWNER" env ADMIN_PASS="$ADMIN_PASS" .venv/bin/python - <<'PY'
import os
from app.db.database import Base, SessionLocal, engine
from app import models  # noqa: F401
from app.core.security import encrypt_secret
from app.services.directory_service import get_or_create_ad_config
Base.metadata.create_all(bind=engine)
db = SessionLocal()
c = get_or_create_ad_config(db)
c.directory_mode, c.dc_host = "live", "127.0.0.1"
c.ldap_port, c.ldaps_port, c.use_ldaps, c.use_starttls, c.verify_tls = 389, 636, True, False, False
c.domain_name, c.netbios_name, c.base_dn = "corp.example.test", "CORP", "DC=corp,DC=example,DC=test"
c.bind_dn, c.bind_password_enc = "Administrator@corp.example.test", encrypt_secret(os.environ["ADMIN_PASS"])
db.commit()
from app.models.sentinel import NetworkDevice
d = db.query(NetworkDevice).filter(NetworkDevice.node_id == "DC1").first()
if d:
    d.ip_address, d.check_port = "127.0.0.1", 636
    db.commit()
print("SENTINEL directory settings updated.")
PY
  )
  CRED="$ROOT/backend/data/samba-dc-credentials.txt"
  printf "Samba AD DC (lab)\nDomain: corp.example.test\nAdministrator password: %s\nDemo users (a.khan, s.ali, z.ahmed) password: %s\n" "$ADMIN_PASS" "$DEMO_PASS" >"$CRED"
  chown "$OWNER" "$CRED"; chmod 600 "$CRED"
  echo "    Credentials saved to $CRED (mode 600)."
else
  echo "    Existing DC data reused; SENTINEL settings left unchanged."
fi

cat <<EOF

  Samba AD DC is running (container: $NAME)
    LDAPS 127.0.0.1:636 · Kerberos :88 · DNS :53 · SMB :445 (loopback only)
    Restart NEXUS SENTINEL to pick up the settings:  ./scripts/stop.sh && ./scripts/start.sh
    Remove the DC:  sudo $0 --remove
EOF
