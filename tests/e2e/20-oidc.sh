#!/usr/bin/env bash
# E2E - 20: OIDC dashboard login against a mock IdP (#8 slice 2)
#
# Covers: full start->authorize->callback->session flow, group->role
# mapping (viewer write 403 / admin write 200), state replay, wrong
# nonce/aud/exp/signature, allowedDomains exact-match rejection,
# unverified email, fail-closed unmapped group, JWKS rotation
# (unknown kid refetch), methods=["oidc"] rejecting password login and
# Basic Auth, and ORBIEN_BREAK_GLASS restoring password login.
#
# Prerequisites: python3, openssl, curl, jq. Locally the script skips
# cleanly when they are missing; in CI a missing prerequisite is a
# failure, never a silent pass.
set -Eeuo pipefail
script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
source "$script_dir/common.sh"

for tool in python3 openssl curl jq; do
  if ! command -v "$tool" >/dev/null 2>&1; then
    if [[ -n "${GITHUB_ACTIONS:-}" ]]; then
      echo "FAIL: $tool is required for the OIDC E2E in CI" >&2
      exit 1
    fi
    echo "SKIP: $tool not available locally; OIDC E2E not run"
    exit 0
  fi
done

SERVER_PORT=49589
DASHBOARD_PORT=49590
IDP_PORT=49591
BG_SERVER_PORT=49593
BG_DASHBOARD_PORT=49592
DB_PASS="oidc-e2e-password-1"
CLIENT_SECRET="oidc-e2e-client-secret"
base="http://127.0.0.1:$DASHBOARD_PORT"
issuer="http://127.0.0.1:$IDP_PORT"
redirect_uri="$base/api/v1/auth/oidc/callback"

start_bg "$LOG_DIR/mock-idp.log" python3 "$script_dir/mock_idp.py" \
  --port "$IDP_PORT" --client-id orbien-e2e \
  --client-secret "$CLIENT_SECRET" --redirect-uri "$redirect_uri"
wait_tcp 127.0.0.1 "$IDP_PORT"
curl -fsS "$issuer/__control/health" >/dev/null

write_config() {
  local file="$1" listen_port="$2" dash_port="$3"
  cat >"$file" <<EOF
listen = "127.0.0.1:$listen_port"

[auth]
token = "$E2E_TOKEN"

[dashboard]
addr = "127.0.0.1"
port = $dash_port
user = "admin"
password = "$DB_PASS"
externalUrl = "http://127.0.0.1:$dash_port"

[dashboard.auth]
methods = ["oidc"]

[dashboard.auth.oidc]
issuer = "$issuer"
clientId = "orbien-e2e"
clientSecret = "$CLIENT_SECRET"
redirectUrl = "$redirect_uri"
allowedDomains = ["example.com"]
roleMap = { admins = "admin", viewers = "viewer" }
allowPrivateIssuer = true
EOF
}

write_config "$RUN_DIR/server-oidc.toml" "$SERVER_PORT" "$DASHBOARD_PORT"
start_bg "$LOG_DIR/server-oidc.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-oidc.toml"
wait_tcp 127.0.0.1 "$SERVER_PORT"
wait_tcp 127.0.0.1 "$DASHBOARD_PORT"

fail() { echo "FAIL: $*" >&2; exit 1; }

# oidc_login <jar> <mock_user> [mock_scenario]
# Drives start -> authorize -> callback; prints the callback HTTP
# status and leaves the session (if any) in <jar>. The callback URL and
# a pre-callback copy of the jar are left in $RUN_DIR for replay tests.
oidc_login() {
  local jar="$1" user="$2" scenario="${3:-}"
  rm -f "$jar"
  local authorize_url callback_url status
  authorize_url="$(curl -sS -c "$jar" -b "$jar" -o /dev/null \
    -w '%{redirect_url}' "$base/api/v1/auth/oidc/start")"
  [[ "$authorize_url" == "$issuer/authorize?"* ]] \
    || fail "start did not redirect to the IdP: $authorize_url"
  authorize_url="${authorize_url}&mock_user=${user}"
  [[ -n "$scenario" ]] && authorize_url="${authorize_url}&mock_scenario=${scenario}"
  callback_url="$(curl -sS -o /dev/null -w '%{redirect_url}' "$authorize_url")"
  [[ "$callback_url" == "$redirect_uri?"* ]] \
    || fail "authorize did not redirect to the callback: $callback_url"
  echo "$callback_url" >"$RUN_DIR/oidc-callback-url.txt"
  cp "$jar" "$RUN_DIR/oidc-jar-pre-callback.txt"
  status="$(curl -sS -b "$jar" -c "$jar" -o "$RUN_DIR/oidc-callback-body.txt" \
    -w '%{http_code}' "$callback_url")"
  echo "$status"
}

# --- Case 1: auth status advertises oidc only ---
status_json="$(curl -fsS "$base/api/v1/auth/status")"
[[ "$(jq -r .data.oidc <<<"$status_json")" == "true" ]] || fail "status oidc != true: $status_json"
[[ "$(jq -r .data.password <<<"$status_json")" == "false" ]] || fail "status password != false: $status_json"
echo "Case 1 PASS: auth status oidc=true password=false"

# --- Case 2: password login and Basic Auth are rejected (oidc-only) ---
code="$(curl -sS -o /dev/null -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$DB_PASS\"}" \
  "$base/api/v1/auth/login")"
[[ "$code" == "403" ]] || fail "password login returned $code, expected 403"
code="$(curl -sS -o /dev/null -w '%{http_code}' -u "admin:$DB_PASS" \
  "$base/api/v1/system/info")"
[[ "$code" == "401" ]] || fail "Basic Auth returned $code, expected 401"
echo "Case 2 PASS: password login 403, Basic Auth 401 under methods=[oidc]"

# --- Case 3: admin group -> admin session, writes allowed ---
jar="$RUN_DIR/oidc-admin-cookies.txt"
code="$(oidc_login "$jar" admin)"
[[ "$code" == "303" ]] || fail "admin callback returned $code: $(cat "$RUN_DIR/oidc-callback-body.txt")"
code="$(curl -sS -b "$jar" -o /dev/null -w '%{http_code}' "$base/api/v1/system/info")"
[[ "$code" == "200" ]] || fail "admin system/info returned $code"
code="$(curl -sS -b "$jar" -o /dev/null -w '%{http_code}' -X DELETE \
  "$base/api/v1/auth/sessions/nobody")"
[[ "$code" == "200" ]] || fail "admin write probe returned $code, expected 200"
echo "Case 3 PASS: admin group login, read 200, write 200"

# --- Case 4: state replay is rejected ---
callback_url="$(cat "$RUN_DIR/oidc-callback-url.txt")"
code="$(curl -sS -b "$RUN_DIR/oidc-jar-pre-callback.txt" -o /dev/null \
  -w '%{http_code}' "$callback_url")"
[[ "$code" == "400" ]] || fail "state replay returned $code, expected 400"
echo "Case 4 PASS: state replay rejected (400)"

# --- Case 5: viewer group -> viewer session, writes 403 ---
jar="$RUN_DIR/oidc-viewer-cookies.txt"
code="$(oidc_login "$jar" viewer)"
[[ "$code" == "303" ]] || fail "viewer callback returned $code"
code="$(curl -sS -b "$jar" -o /dev/null -w '%{http_code}' "$base/api/v1/system/info")"
[[ "$code" == "200" ]] || fail "viewer system/info returned $code"
code="$(curl -sS -b "$jar" -o /dev/null -w '%{http_code}' -X DELETE \
  "$base/api/v1/auth/sessions/nobody")"
[[ "$code" == "403" ]] || fail "viewer write probe returned $code, expected 403"
echo "Case 5 PASS: viewer group login, read 200, write 403"

# --- Case 6: policy rejections (403) ---
for user in outsider subdomain unverified unmapped; do
  jar="$RUN_DIR/oidc-$user-cookies.txt"
  code="$(oidc_login "$jar" "$user")"
  [[ "$code" == "403" ]] || fail "$user callback returned $code, expected 403"
  code="$(curl -sS -b "$jar" -o /dev/null -w '%{http_code}' "$base/api/v1/system/info")"
  [[ "$code" == "401" ]] || fail "$user got a session (info $code)"
  echo "Case 6 PASS: $user rejected (403, no session)"
done

# --- Case 7: corrupted ID tokens (401) ---
for scenario in wrong_nonce wrong_aud expired bad_sig; do
  jar="$RUN_DIR/oidc-$scenario-cookies.txt"
  code="$(oidc_login "$jar" admin "$scenario")"
  [[ "$code" == "401" ]] || fail "$scenario callback returned $code, expected 401"
  echo "Case 7 PASS: $scenario rejected (401)"
done

# --- Case 8: JWKS rotation — unknown kid triggers refetch ---
curl -fsS "$issuer/__control/rotate" >/dev/null
jar="$RUN_DIR/oidc-rotated-cookies.txt"
code="$(oidc_login "$jar" admin)"
[[ "$code" == "303" ]] || fail "post-rotation callback returned $code: $(cat "$RUN_DIR/oidc-callback-body.txt")"
code="$(curl -sS -b "$jar" -o /dev/null -w '%{http_code}' "$base/api/v1/system/info")"
[[ "$code" == "200" ]] || fail "post-rotation system/info returned $code"
echo "Case 8 PASS: login after JWKS rotation"

# --- Case 9: break-glass restores password login on a second instance ---
write_config "$RUN_DIR/server-oidc-breakglass.toml" "$BG_SERVER_PORT" "$BG_DASHBOARD_PORT"
export ORBIEN_BREAK_GLASS=1
start_bg "$LOG_DIR/server-oidc-breakglass.log" \
  "$BIN_DIR/orbien-server" -c "$RUN_DIR/server-oidc-breakglass.toml"
unset ORBIEN_BREAK_GLASS
wait_tcp 127.0.0.1 "$BG_SERVER_PORT"
wait_tcp 127.0.0.1 "$BG_DASHBOARD_PORT"
bg_base="http://127.0.0.1:$BG_DASHBOARD_PORT"
bg_jar="$RUN_DIR/oidc-breakglass-cookies.txt"
rm -f "$bg_jar"
code="$(curl -sS -c "$bg_jar" -o /dev/null -w '%{http_code}' -X POST \
  -H 'Content-Type: application/json' \
  -d "{\"username\":\"admin\",\"password\":\"$DB_PASS\"}" \
  "$bg_base/api/v1/auth/login")"
[[ "$code" == "200" ]] || fail "break-glass password login returned $code"
code="$(curl -sS -b "$bg_jar" -o /dev/null -w '%{http_code}' \
  "$bg_base/api/v1/system/info")"
[[ "$code" == "200" ]] || fail "break-glass system/info returned $code"
echo "Case 9 PASS: ORBIEN_BREAK_GLASS password login works"

echo "=== OIDC E2E PASS ==="
