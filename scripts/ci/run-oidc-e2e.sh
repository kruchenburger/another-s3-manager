#!/usr/bin/env bash
# Remote CI only. Raw process/browser outputs never become upload inputs.
set -euo pipefail
private_dir=$(mktemp -d)
op_pid=''
asm_pid=''
cleanup() {
  if [[ -n "$asm_pid" ]]; then kill "$asm_pid" 2>/dev/null || true; fi
  if [[ -n "$op_pid" ]]; then kill "$op_pid" 2>/dev/null || true; fi
  if [[ -n "$asm_pid" ]]; then wait "$asm_pid" 2>/dev/null || true; fi
  if [[ -n "$op_pid" ]]; then wait "$op_pid" 2>/dev/null || true; fi
  rm -rf -- "$private_dir"
}
trap cleanup EXIT INT TERM
export DATA_DIR="$private_dir/data"
mkdir -p "$DATA_DIR"
export S3_FILE_MANAGER_CONFIG="$private_dir/config.json"
export PUBLIC_URL='http://asm.oidc.test:8080'
export OIDC_ISSUER='http://op.identity.test:8091'
export OIDC_CLIENT_ID='asm'
unset OIDC_CLIENT_SECRET OIDC_CLIENT_SECRET_FILE
export OIDC_ALLOWED_PRIVATE_ORIGINS='http://op.identity.test:8091'
export OIDC_ALLOW_INSECURE_HTTP=true COOKIE_SECURE=false LOCAL_LOGIN=all
export JWT_SECRET_KEY='oidc-ci-session-secret-canary'
export ADMIN_PASSWORD='FixturePassword1'
export OIDC_E2E=1 E2E_BASE_URL="$PUBLIC_URL"
export OIDC_PRIVATE_OUTPUT="$private_dir/browser"
export NO_PROXY='asm.oidc.test,op.identity.test,127.0.0.1'
export no_proxy="$NO_PROXY"
cat > "$S3_FILE_MANAGER_CONFIG" <<'JSON'
{"roles": [], "auth": {"oidc": {"role_mapping": {"rules": [{"claim": "groups", "value": "data-team", "admin": true}]}}}}
JSON
if ! uv run pytest -o addopts= tests/test_oidc_login_integration.py tests/access/test_access_oidc_tokens.py >"$private_dir/python.log" 2>&1; then
  printf 'OIDC independent-key integration failed; sanitized tail:\n'
  python3 scripts/ci/oidc_sanitize.py "$private_dir/python.log" 60 || true
  exit 1
fi
start_stack() {
  uv run python -m tests.oidc.fake_op >>"$private_dir/op.log" 2>&1 &
  op_pid=$!
  uv run python -m another_s3_manager.main >>"$private_dir/asm.log" 2>&1 &
  asm_pid=$!
  local ready=false
  for _ in $(seq 1 60); do
    if curl --noproxy '*' -fsS "$PUBLIC_URL/api/app-info" 2>/dev/null | python -c 'import json,sys; sys.exit(not json.load(sys.stdin)["auth"]["oidc_available"])' 2>/dev/null; then
      ready=true
      break
    fi
    sleep 1
  done
  if [[ "$ready" != true ]]; then
    printf 'OIDC readiness failed; sanitized tails:\n'
    python3 scripts/ci/oidc_sanitize.py "$private_dir/op.log" 30 || true
    python3 scripts/ci/oidc_sanitize.py "$private_dir/asm.log" 40 || true
    exit 1
  fi
}
stop_stack() {
  kill "$asm_pid" "$op_pid" 2>/dev/null || true
  wait "$asm_pid" 2>/dev/null || true
  wait "$op_pid" 2>/dev/null || true
  asm_pid=''
  op_pid=''
  # In case the uv wrapper did not pass the signal on to the server it started.
  pkill -f 'python -m another_s3_manager.main' 2>/dev/null || true
  pkill -f 'python -m tests.oidc.fake_op' 2>/dev/null || true
  # The ports must be free before the next start.
  for _ in $(seq 1 20); do
    if ! curl --noproxy '*' -s -o /dev/null "$PUBLIC_URL/api/app-info" && ! curl --noproxy '*' -s -o /dev/null "$OIDC_ISSUER/.well-known/openid-configuration"; then
      return 0
    fi
    sleep 1
  done
  printf 'OIDC stack did not stop\n'
  exit 1
}
start_stack
result=0
(cd frontend && npx playwright test --project=oidc) >"$private_dir/browser.log" 2>&1 || result=$?
if [[ "$result" == 0 ]]; then
  # Phase 2, the MCP OAuth round trip (1.8.0). OAuth refuses a plain-http PUBLIC_URL
  # except on loopback, the exception the code keeps for local runs. The first phase
  # keeps its non-loopback host (cookie and cross-site checks need it), so the same
  # stack restarts on 127.0.0.1 with OAuth on and one admin-added client.
  stop_stack
  export PUBLIC_URL='http://127.0.0.1:8080' E2E_BASE_URL='http://127.0.0.1:8080'
  export MCP_OAUTH_ENABLED=true OIDC_OAUTH_E2E=1
  cat > "$private_dir/oauth.json" <<'JSON'
{"schema_version": 2, "roles": [], "auth": {"oidc": {"role_mapping": {"rules": [{"claim": "groups", "value": "data-team", "admin": true}]}}},
 "mcp_oauth": {"enabled": true, "clients": [{"id": "adm_e2e", "name": "E2E client", "redirect_uris": ["http://127.0.0.1/callback"]}]}}
JSON
  # The first start imported config.json, so the operator's command changes the settings now.
  if ! uv run asm config apply --from "$private_dir/oauth.json" --force --yes >"$private_dir/apply.log" 2>&1; then
    printf 'asm config apply failed; sanitized tail:\n'
    python3 scripts/ci/oidc_sanitize.py "$private_dir/apply.log" 20 || true
    exit 1
  fi
  start_stack
  (cd frontend && npx playwright test --project=oidc-oauth) >>"$private_dir/browser.log" 2>&1 || result=$?
fi
# Nothing from the private directory is uploaded, including on retry/failure.
# Check output-facing policy before emitting even a constant status summary.
if find "$private_dir/browser" -type f \( -name '*.zip' -o -name '*.webm' -o -name '*.png' -o -name '*.html' \) -print -quit 2>/dev/null | grep -q .; then
  printf 'OIDC artifact policy failed; outputs withheld.\n'
  exit 1
fi
summary='OIDC fake-provider browser checks completed.'
if printf '%s' "$summary" | grep -Eq 'oidc-ci-session-secret-canary|FixturePassword1|code=|state=|access_token'; then
  exit 1
fi
if [[ "$result" != 0 ]]; then
  printf 'OIDC browser checks failed; sanitized tails:\n'
  python3 scripts/ci/oidc_sanitize.py "$private_dir/browser.log" 80 || true
  python3 scripts/ci/oidc_sanitize.py "$private_dir/asm.log" 30 || true
  exit "$result"
fi
printf '%s\n' "$summary"
