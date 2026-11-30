# SPDX-License-Identifier: AGPL-3.0-or-later
#
# A Keycloak of the suites' own, for single sign-on (point 14.1): the realm
# "fox" from scripts/testdata/sso-realm.json, synthetic people and secrets
# only, on this machine's port 8180 (http, which FoxByte allows only to this
# machine). Sourced by integration_test.sh and integration_ui.sh.
#
#   kc_up    start it (fresh), and wait until the realm answers
#   kc_down  remove it
KC_IMAGE="quay.io/keycloak/keycloak:26.8.1"
KC_NAME="fox-test-keycloak"
KC_ISSUER="http://localhost:8180/realms/fox"
KC_REALM_FILE="$(cd "$(dirname "${BASH_SOURCE[0]}")/../testdata" && pwd)/sso-realm.json"

kc_down() { sudo docker rm -fv "$KC_NAME" >/dev/null 2>&1; }

kc_up() {
  kc_down
  sudo docker run -d --name "$KC_NAME" -p 127.0.0.1:8180:8080 \
    -e KC_BOOTSTRAP_ADMIN_USERNAME=kcadmin -e KC_BOOTSTRAP_ADMIN_PASSWORD=kcadmin-test \
    -v "$KC_REALM_FILE:/opt/keycloak/data/import/fox.json:ro" \
    "$KC_IMAGE" start-dev --import-realm >/dev/null || return 1
  for _ in $(seq 1 120); do
    curl -sf "$KC_ISSUER/.well-known/openid-configuration" >/dev/null 2>&1 && return 0
    sleep 1
  done
  echo "  (keycloak did not answer in 120s; its log:)"; sudo docker logs --tail 30 "$KC_NAME" 2>&1 | sed 's/^/    /'
  return 1
}

# kc_login <console jar> <provider> <username> [password]: signs in through
# FoxByte's /auth/sso/<provider> and Keycloak's own login form, as a browser
# would, and prints where FoxByte sent the browser at the end.
kc_login() {
  local jar="$1" p="$2" user="$3" pw="${4:-kc-password-1}" kj url form action cb
  kj="$(mktemp)"
  url="$(curl -sk -b "$jar" -c "$jar" -o /dev/null -w '%{redirect_url}' "https://localhost:8080/auth/sso/$p")"
  case "$url" in "$KC_ISSUER"*) ;; *) rm -f "$kj"; echo "$url"; return;; esac
  form="$(curl -s -b "$kj" -c "$kj" "$url")"
  action="$(printf '%s' "$form" | grep -o 'id="kc-form-login"[^>]*action="[^"]*"' | grep -o 'action="[^"]*"' | sed 's/^action="//; s/"$//; s/&amp;/\&/g')"
  [ -z "$action" ] && action="$(printf '%s' "$form" | grep -o 'action="[^"]*login-actions/authenticate[^"]*"' | head -1 | sed 's/^action="//; s/"$//; s/&amp;/\&/g')"
  cb="$(curl -s -b "$kj" -c "$kj" -o /dev/null -w '%{redirect_url}' --data-urlencode "username=$user" --data-urlencode "password=$pw" --data-urlencode credentialId= "$action")"
  rm -f "$kj"
  case "$cb" in https://localhost:8080/auth/sso/*) ;; *) echo "keycloak-refused:$cb"; return;; esac
  curl -sk -b "$jar" -c "$jar" -o /dev/null -w '%{redirect_url}' "$cb"
}
