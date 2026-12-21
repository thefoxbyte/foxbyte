# SPDX-License-Identifier: AGPL-3.0-or-later
#
# An OpenLDAP of the suites' own, for single sign-on's directory (point 14.4):
# dc=corp,dc=example from scripts/testdata/sso-directory.ldif, synthetic people
# only, on this machine's port 1389 (plain ldap, which FoxByte allows only to
# this machine). Sourced by integration_test.sh.
#
#   ldap_up      start it (fresh), and wait until it answers
#   ldap_down    remove it
#   ldap_admin   run an ldap* client inside it as the directory's admin
LDAP_IMAGE="osixia/openldap:1.5.0"
LDAP_NAME="fox-test-ldap"
LDAP_URL="ldap://localhost:1389"
LDAP_ADMIN_DN="cn=admin,dc=corp,dc=example"
LDAP_ADMIN_PW="ldap-admin-test"
LDAP_SEED="$(cd "$(dirname "${BASH_SOURCE[0]}")/../testdata" && pwd)/sso-directory.ldif"

ldap_down() { sudo docker rm -fv "$LDAP_NAME" >/dev/null 2>&1; }

ldap_up() {
  ldap_down
  local seed; seed="$(mktemp -d)"; cp "$LDAP_SEED" "$seed/50-people.ldif"; chmod -R a+rX "$seed"
  # osixia's slapd sizes itself by the open-file limit: unbounded, it takes
  # all the memory there is.
  sudo docker run -d --name "$LDAP_NAME" --ulimit nofile=1024:1024 -p 127.0.0.1:1389:389 \
    -e LDAP_ORGANISATION="Corp" -e LDAP_DOMAIN="corp.example" -e LDAP_ADMIN_PASSWORD="$LDAP_ADMIN_PW" -e LDAP_TLS=false \
    -v "$seed:/container/service/slapd/assets/config/bootstrap/ldif/custom" \
    "$LDAP_IMAGE" --copy-service >/dev/null || return 1
  # The answer is read whole before grep looks at it: under the suites'
  # pipefail, `docker exec … | grep -q` fails when grep stops at the match
  # while docker is still writing (SIGPIPE, exit 141), so a directory that
  # answers can look like one that does not (the nightlies of 19 and 21 Dec).
  local out
  for _ in $(seq 1 60); do
    out="$(ldap_admin ldapsearch -b "uid=alice,ou=people,dc=corp,dc=example" -s base dn 2>/dev/null)"
    grep -q '^dn: uid=alice' <<<"$out" && return 0
    sleep 1
  done
  echo "  (openldap did not answer in 60s; its log:)"; sudo docker logs --tail 30 "$LDAP_NAME" 2>&1 | sed 's/^/    /'
  return 1
}

ldap_admin() { local c="$1"; shift; sudo docker exec -i "$LDAP_NAME" "$c" -x -H ldap://localhost -D "$LDAP_ADMIN_DN" -w "$LDAP_ADMIN_PW" "$@"; }
