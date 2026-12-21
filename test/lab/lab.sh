#!/usr/bin/env bash
# Disposable Logto for the CLI's end-to-end tests. The tests create what they need (the CLI's native apps, a test
# resource, people and an agent). With KUBNID_INFRA pointing at a checkout of kubnid/infra, infra's configure.sh
# is applied first, for parity with production (claims script, durations, sign-in experience).
#   lab.sh up     start, seed a Management API app, apply configure.sh -> lab.env
#   lab.sh down   remove everything (containers and data)
# Then: go test -tags e2e ./e2e
# lab.env holds throwaway credentials of this local Logto only (git-ignored).
set -euo pipefail
cd "$(dirname "$0")"
INFRA="${KUBNID_INFRA:-}"
L=http://localhost:3411
case "${1:-up}" in
  down) docker compose down -v; rm -f lab.env; exit 0 ;;
  up) ;;
  *) echo "usage: lab.sh up|down" >&2; exit 2 ;;
esac
docker compose up -d >/dev/null
for i in $(seq 1 90); do curl -fsS "$L/oidc/.well-known/openid-configuration" >/dev/null 2>&1 && break; sleep 2; done
P() { docker compose exec -T postgres psql -U logto -d logto -tAc "$1"; }
role=$(P "select id from roles where tenant_id='default' and name='Logto Management API access'")
SEC=$(P "select secret from applications where tenant_id='default' and id='labadmin'")
if [ -z "$SEC" ]; then
  SEC=$(openssl rand -hex 24)
  P "insert into applications (tenant_id,id,name,secret,description,type,oidc_client_metadata,custom_client_metadata) values ('default','labadmin','lab admin','$SEC',null,'MachineToMachine','{\"redirectUris\":[],\"postLogoutRedirectUris\":[]}','{}')" >/dev/null
  P "insert into applications_roles (tenant_id,id,application_id,role_id) values ('default','labadminrole','labadmin','$role')" >/dev/null
fi
T=$(curl -fsS -u "labadmin:$SEC" "$L/oidc/token" -d grant_type=client_credentials -d resource=https://default.logto.app/api -d scope=all | jq -r .access_token)
if [ -n "$INFRA" ]; then LOGTO_URL=$L LOGTO_TOKEN=$T LOGTO_PLATFORM_APP_ID=labadmin bash "$INFRA/services/logto/configure.sh" >/dev/null; fi
umask 077
cat > lab.env <<ENV
LOGTO_URL=$L
LAB_ADMIN_ID=labadmin
LAB_ADMIN_SECRET=$SEC
ENV
echo "lab Logto ready at $L (lab.env written)"
