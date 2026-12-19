#!/usr/bin/env bash
# Image smoke with a server database: start the PUBLISHED image with
# PostgreSQL or MySQL and walk the documented path end to end.
#
#   Phase A  existing SQLite install (repo docker-compose.yml, no overlay):
#            admin adds a MinIO role, creates user `smoke` with an MCP token,
#            uploads a file.
#   Phase B  move to the server database with the docs block from
#            docs/database.md ("Move from SQLite").
#   Phase C  everything from phase A still works on the server database, the
#            rows really live there, writes survive a restart, logs are clean.
#   Phase D  fresh install from the self-hosting template plus the overlay
#            (docs/quick-start.md steps 1-3 + docs/database.md "Set up Compose").
#
# The image is never built: a generated override sets services.app.image, so
# the docs' `$C pull app` pulls it (docs say a source checkout would use
# `$C build app`; we deliberately test the published image instead).
#
# Usage: bash scripts/ci/db-image-smoke.sh <postgres|mysql> <image>
#
# Writes outside the checkout: ../asm-secrets (the path the overlays expect)
# and a temporary work directory. It refuses to run when ../asm-secrets,
# ./.env or ./data already exist, so it never clobbers a developer setup.
# Meant for CI (GitHub-hosted runner); LOG_DIR receives compose logs.
set -euo pipefail

ENGINE="${1:-}"
IMAGE="${2:-}"
case "$ENGINE" in
  postgres | mysql) ;;
  *)
    echo "usage: $0 <postgres|mysql> <image>" >&2
    exit 2
    ;;
esac
if ! grep -Eq '^[a-z0-9][a-z0-9./_:@-]*$' <<<"$IMAGE"; then
  echo "invalid image reference: '$IMAGE'" >&2
  exit 2
fi
for tool in docker curl jq openssl; do
  command -v "$tool" >/dev/null || {
    echo "missing tool: $tool" >&2
    exit 2
  }
done

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
SECRETS="$(cd "$ROOT/.." && pwd)/asm-secrets"
WORK="$(mktemp -d)"
LOG_DIR="${LOG_DIR:-$WORK/logs}"
mkdir -p "$LOG_DIR"
EXTRA="$WORK/smoke-extra.yml"
FRESH_DIR="$WORK/asm-fresh-$ENGINE"
OVERLAY="docker/docker-compose.${ENGINE}.yml"

export APP_PORT=18080
BASE="http://localhost:${APP_PORT}"
FRESH_BASE="http://127.0.0.1:18082"
BUCKET="smoke"
ROLE="minio"

PASS=0
FAIL=0
ok() { PASS=$((PASS + 1)); echo "  ok: $1"; }
fail() { FAIL=$((FAIL + 1)); echo "  FAIL: $1"; }
note() { echo "  note: $1"; }
indent() { while IFS= read -r line; do echo "    | $line"; done <<<"$1"; }
step() { # step <desc> <command...>: ok when the command exits 0
  local desc="$1" out
  shift
  if out="$("$@" 2>&1)"; then
    ok "$desc"
  else
    fail "$desc"
    indent "$(tail -n 20 <<<"$out")"
  fi
}
check() { # check <desc> <expected> <actual>
  if [ "$2" = "$3" ]; then ok "$1"; else fail "$1 (expected '$2', got '$3')"; fi
}
contains() { # contains <desc> <needle> <haystack>
  # Here-strings, not pipes: with pipefail an early grep -q exit can fail the pipe.
  if grep -Fq -- "$2" <<<"$3"; then ok "$1"; else fail "$1 (missing '$2' in: ${3:0:400})"; fi
}
die() {
  echo "FATAL: $1"
  echo
  echo "db-image-smoke ($ENGINE): PASS=${PASS} FAIL=$((FAIL + 1))"
  exit 1
}

# Compose wrappers. A = existing install without the overlay (phase A),
# C = the docs' $C (repo compose + overlay) plus our image/MinIO override,
# F = the fresh install directory (template + overlay, exactly the docs line).
A() { (cd "$ROOT" && docker compose -f docker-compose.yml -f "$EXTRA" "$@"); }
C() { (cd "$ROOT" && docker compose -f docker-compose.yml -f "$OVERLAY" -f "$EXTRA" "$@"); }
F() { (cd "$FRESH_DIR" && docker compose -f docker-compose.yml -f "$OVERLAY" "$@"); }

CREATED_SECRETS=0
CREATED_ENV=0
CREATED_DATA=0
# Save logs of a compose project that still has containers, then remove it
# with its volumes. Safe to call twice: an empty project is skipped.
teardown() { # teardown <compose fn> <log prefix>
  if [ -n "$("$1" ps -a -q 2>/dev/null)" ]; then
    "$1" ps -a >"$LOG_DIR/$2-ps.txt" 2>&1
    "$1" logs --no-color --timestamps >"$LOG_DIR/$2-compose.log" 2>&1
  fi
  "$1" down -v --remove-orphans >/dev/null 2>&1 || true
}
cleanup() {
  set +e
  echo "== cleanup"
  if [ -f "$EXTRA" ]; then teardown C existing; fi
  if [ -f "$FRESH_DIR/docker-compose.yml" ]; then teardown F fresh; fi
  # ./data is owned by uid 1001 (init-data chowns it); wipe it from a container.
  if [ "$CREATED_DATA" = 1 ]; then
    docker run --rm -v "$ROOT/data:/wipe" alpine:3 sh -c 'rm -rf /wipe/* /wipe/.[!.]* 2>/dev/null || true' >/dev/null 2>&1
    rmdir "$ROOT/data" >/dev/null 2>&1
  fi
  if [ "$CREATED_ENV" = 1 ]; then rm -f "$ROOT/.env"; fi
  if [ "$CREATED_SECRETS" = 1 ]; then rm -rf "$SECRETS"; fi
  case "$LOG_DIR" in "$WORK"/*) ;; *) rm -rf "$WORK" ;; esac
}
trap cleanup EXIT

for path in "$SECRETS" "$ROOT/.env" "$ROOT/data"; do
  if [ -e "$path" ]; then die "$path already exists; refusing to overwrite a local setup"; fi
done

code() { curl -s -o /dev/null -w '%{http_code}' "$@"; }

wait_health() { # wait_health <base url> <label> <logs command...>
  local base="$1" label="$2"
  shift 2
  for _ in $(seq 1 90); do
    if [ "$(code "$base/health")" = "200" ]; then
      ok "$label: /health is 200"
      return 0
    fi
    sleep 2
  done
  echo "health check timed out; last app logs:"
  "$@" logs --no-color --tail 80 app || true
  die "$label: app did not become healthy"
}

login() { # login <base> <jar> <user> <password>  -> prints HTTP status
  curl -s -c "$2" -o /dev/null -w '%{http_code}' -X POST "$1/api/login" \
    --data-urlencode "username=$3" --data-urlencode "password=$4"
}
csrf() { # csrf <base> <jar>
  curl -s -b "$2" "$1/api/me" | jq -r '.csrf_token // empty' 2>/dev/null || true
}

# A server log must not show a crash: no traceback, no CRITICAL, no 5xx.
check_logs() { # check_logs <label> <file>
  local hits
  hits="$(grep -nE 'Traceback|CRITICAL|HTTP/[0-9.]+" 5[0-9][0-9]' "$2" || true)"
  if [ -z "$hits" ]; then
    ok "$1: app log has no Traceback, CRITICAL or 5xx"
  else
    fail "$1: app log has errors:"
    printf '%s\n' "$hits" | head -20
  fi
}

# Run SQL inside the db container as the asm account.
db_query() { # db_query <compose fn> <sql>
  local fn="$1" sql="$2"
  if [ "$ENGINE" = postgres ]; then
    "$fn" exec -T db psql -U asm -d asm -tA -c "$sql"
  else
    # shellcheck disable=SC2016  # $1 and $(...) expand inside the container
    "$fn" exec -T db sh -c 'MYSQL_PWD="$(cat /run/secrets/db_password)" exec mysql -uasm -N -B asm -e "$1"' sh "$sql"
  fi
}

# MCP over streamable HTTP: initialize -> notifications/initialized -> tools/call.
MCP_SESSION=""
mcp_post() { # mcp_post <token> <json body> [header dump file]
  local args=(-s -X POST -H "Authorization: Bearer $1" -H 'Content-Type: application/json'
    -H 'Accept: application/json, text/event-stream')
  if [ -n "$MCP_SESSION" ]; then args+=(-H "mcp-session-id: $MCP_SESSION"); fi
  if [ -n "${3:-}" ]; then args+=(-D "$3"); fi
  curl "${args[@]}" -d "$2" "$BASE/mcp/" || true
}
mcp_init() { # mcp_init <token>  -> sets MCP_SESSION, prints initialize body
  local hdr="$WORK/mcp-headers.txt" body
  MCP_SESSION=""
  body="$(mcp_post "$1" '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2024-11-05","capabilities":{},"clientInfo":{"name":"db-image-smoke","version":"1"}}}' "$hdr")"
  MCP_SESSION="$(tr -d '\r' <"$hdr" | sed -n 's/^[Mm][Cc][Pp]-[Ss]ession-[Ii][Dd]: *//p' | head -1)"
  mcp_post "$1" '{"jsonrpc":"2.0","method":"notifications/initialized"}' >/dev/null
  printf '%s' "$body"
}
mcp_tool() { # mcp_tool <token> <id> <tool name> <arguments json>
  mcp_post "$1" "{\"jsonrpc\":\"2.0\",\"id\":$2,\"method\":\"tools/call\",\"params\":{\"name\":\"$3\",\"arguments\":$4}}"
}

echo "== setup ($ENGINE, $IMAGE)"

# The schema head of the image under test, not of this checkout: the same script
# smokes older published images and the release candidate.
IMAGE_HEAD="$(docker run --rm --entrypoint python "$IMAGE" -c \
  'from another_s3_manager.database import SCHEMA_HEAD; print(SCHEMA_HEAD)' 2>/dev/null)" ||
  die "cannot read the schema head from $IMAGE"
grep -Eq '^[0-9a-f]{12}$|^c[0-9]{3}a[0-9]{3}$' <<<"$IMAGE_HEAD" || die "unexpected schema head from $IMAGE: '$IMAGE_HEAD'"
note "image schema head: $IMAGE_HEAD"

# .env from .env.example (docker-compose.yml reads it via env_file).
JWT="$(openssl rand -hex 32)"
ADMIN_PW="Adm-$(openssl rand -hex 12)-X1"
SMOKE_PW="Smk-$(openssl rand -hex 12)-Q9"
SMOKE2_PW="Smk-$(openssl rand -hex 12)-R8"
sed -e "s|^JWT_SECRET_KEY=.*|JWT_SECRET_KEY=${JWT}|" \
  -e "s|^ADMIN_PASSWORD=.*|ADMIN_PASSWORD=${ADMIN_PW}|" \
  "$ROOT/.env.example" >"$ROOT/.env"
CREATED_ENV=1
grep -q "^JWT_SECRET_KEY=${JWT}$" "$ROOT/.env" || die ".env.example has no JWT_SECRET_KEY line to fill"
grep -q "^ADMIN_PASSWORD=${ADMIN_PW}$" "$ROOT/.env" || die ".env.example has no ADMIN_PASSWORD line to fill"
mkdir -p "$ROOT/data"
CREATED_DATA=1

# Secrets exactly as the table in docs/database.md "Set up Compose".
write_secrets() { # write_secrets <dir>
  local dir="$1" pw root_pw url_file
  mkdir -p "$dir"
  pw="$(openssl rand -hex 32)"
  if [ "$ENGINE" = postgres ]; then
    printf '%s' "$pw" >"$dir/postgres-password"
    printf 'postgresql://asm:%s@db:5432/asm\n' "$pw" >"$dir/postgres-url"
    url_file="$dir/postgres-url"
  else
    root_pw="$(openssl rand -hex 32)"
    printf '%s' "$pw" >"$dir/mysql-password"
    printf '%s' "$root_pw" >"$dir/mysql-root-password"
    printf 'mysql://asm:%s@db:3306/asm\n' "$pw" >"$dir/mysql-url"
    url_file="$dir/mysql-url"
  fi
  # Compose bind-mounts file secrets with host ownership and mode. The docs ask
  # for "readable by the database container" without naming a UID: the postgres
  # and mysql images read the password files as uid 999, so they get 0644. The
  # URL file must be readable by the app's uid 1001; GitHub's runner user is
  # already uid 1001, elsewhere we chown it.
  chmod 0644 "$dir"/*-password
  chmod 0600 "$url_file"
  if [ "$(id -u)" != 1001 ]; then sudo chown 1001:1001 "$url_file"; fi
}
write_secrets "$SECRETS"
CREATED_SECRETS=1

# Override: published image instead of a build, plus MinIO on the compose network
# (same pinned images as docker/docker-compose.minio.yml, no published ports).
MINIO_IMAGE="$(grep -m1 -o 'cgr.dev/chainguard/minio@sha256:[0-9a-f]*' "$ROOT/docker/docker-compose.minio.yml")"
MC_IMAGE="$(grep -m1 -o 'cgr.dev/chainguard/minio-client@sha256:[0-9a-f]*' "$ROOT/docker/docker-compose.minio.yml")"
[ -n "$MINIO_IMAGE" ] && [ -n "$MC_IMAGE" ] || die "cannot read MinIO image pins from docker/docker-compose.minio.yml"
cat >"$EXTRA" <<EOF
services:
  app:
    image: ${IMAGE}
    # Never build: this smoke tests the published image.
    build: !reset null
    environment:
      # From 2.0.0 a new installation refuses private endpoints that are not listed.
      ASM_ALLOWED_STORAGE_ORIGINS: http://minio:9000
  minio:
    image: ${MINIO_IMAGE}
    environment:
      MINIO_ROOT_USER: smoke-minio-user
      MINIO_ROOT_PASSWORD: smoke-minio-secret
    command: server /data
    healthcheck:
      test: ["CMD-SHELL", "exec 3<>/dev/tcp/127.0.0.1/9000"]
      interval: 3s
      timeout: 3s
      retries: 20
  minio-init:
    image: ${MC_IMAGE}
    depends_on:
      minio:
        condition: service_healthy
    entrypoint: ["/bin/sh", "-c"]
    command:
      - mc alias set local http://minio:9000 smoke-minio-user smoke-minio-secret && mc mb --ignore-existing local/${BUCKET}
    restart: "no"
EOF

ROLE_JSON="$(jq -cn --arg role "$ROLE" --arg bucket "$BUCKET" '{roles: [{
  name: $role, type: "s3_compatible", endpoint_url: "http://minio:9000",
  access_key_id: "smoke-minio-user", secret_access_key: "smoke-minio-secret",
  addressing_style: "path", region: "us-east-1", allowed_buckets: [$bucket],
  allow_delete: true, description: "CI smoke MinIO"}]}')"

ADMIN_JAR="$WORK/admin.jar"
SMOKE_JAR="$WORK/smoke.jar"
JAR="$WORK/scratch.jar"
PHASE_A_TEXT="phase A $(openssl rand -hex 8)"
printf '%s' "$PHASE_A_TEXT" >"$WORK/phase-a.txt"

echo "== Phase A: existing SQLite install"
A pull app >/dev/null 2>&1 || die "cannot pull $IMAGE"
ok "pulled $IMAGE"
A up -d minio >/dev/null 2>&1 || die "MinIO did not start"
A run --rm minio-init >"$LOG_DIR/minio-init.log" 2>&1 || die "MinIO bucket setup failed (see minio-init.log)"
ok "MinIO bucket '$BUCKET' ready"
A up -d --no-build app >/dev/null 2>&1 || die "app did not start on SQLite"
wait_health "$BASE" "SQLite" A
check "running app uses the published image" "$IMAGE" \
  "$(docker inspect -f '{{.Config.Image}}' "$(A ps -q app)")"
STATUS="$(A exec -T app asm db status 2>&1 || true)"
contains "SQLite: asm db status shows sqlite" "database:  sqlite" "$STATUS"
contains "SQLite: schema is current" "$IMAGE_HEAD (up to date)" "$STATUS"

check "admin login (SQLite)" 200 "$(login "$BASE" "$ADMIN_JAR" admin "$ADMIN_PW")"
ADMIN_CSRF="$(csrf "$BASE" "$ADMIN_JAR")"
[ -n "$ADMIN_CSRF" ] || die "no CSRF token for admin"
check "admin adds MinIO role at http://minio:9000 (private host, listed origin)" 200 "$(
  code -b "$ADMIN_JAR" -H "X-CSRF-Token: $ADMIN_CSRF" -H 'Content-Type: application/json' \
    -X POST "$BASE/api/config" -d "$ROLE_JSON"
)"
check "admin creates user smoke with the role" 200 "$(
  code -b "$ADMIN_JAR" -H "X-CSRF-Token: $ADMIN_CSRF" -X POST "$BASE/api/admin/users" \
    --form-string username=smoke --form-string "password=$SMOKE_PW" \
    --form-string is_admin=false --form-string "allowed_roles=$ROLE" \
    --form-string must_change_password=false
)"
check "admin uploads phase-a.txt" 200 "$(
  code -b "$ADMIN_JAR" -H "X-CSRF-Token: $ADMIN_CSRF" -X POST "$BASE/api/buckets/$BUCKET/upload" \
    -F "file=@$WORK/phase-a.txt" --form-string key=phase-a.txt --form-string "role=$ROLE"
)"
check "smoke login (SQLite)" 200 "$(login "$BASE" "$SMOKE_JAR" smoke "$SMOKE_PW")"
SMOKE_CSRF="$(csrf "$BASE" "$SMOKE_JAR")"
TOKEN="$(curl -s -b "$SMOKE_JAR" -H "X-CSRF-Token: $SMOKE_CSRF" -H 'Content-Type: application/json' \
  -X POST "$BASE/api/me/tokens" -d '{"name":"smoke-mcp"}' | jq -r '.token_plaintext // empty' 2>/dev/null || true)"
[ -n "$TOKEN" ] || die "smoke could not create an MCP token"
ok "smoke creates an MCP token"
# Not $(...): mcp_init must set MCP_SESSION in this shell, not in a subshell.
mcp_init "$TOKEN" >"$WORK/mcp-init.json"
INIT="$(cat "$WORK/mcp-init.json")"
contains "MCP initialize on SQLite" '"serverInfo"' "$INIT"
contains "MCP list_files on SQLite sees phase-a.txt" "phase-a.txt" \
  "$(mcp_tool "$TOKEN" 2 list_files "{\"role\":\"$ROLE\",\"bucket\":\"$BUCKET\"}")"
A logs --no-color app >"$LOG_DIR/phase-a-app.log" 2>&1 || true
check_logs "SQLite" "$LOG_DIR/phase-a-app.log"

echo "== Phase B: move to $ENGINE with the docs block (docs/database.md, Move from SQLite)"
# Each step of the docs' && chain runs separately so a failure names its step.
step "docs: \$C pull app" C pull app
if VERSION_OUT="$(C run --rm --no-deps app asm --version 2>&1)"; then
  ok "docs: \$C run --rm --no-deps app asm --version"
else
  fail "docs: asm --version failed: $VERSION_OUT"
fi
# The repo's source compose file sets APP_VERSION=dev, which masks the image's
# version (docs: "A local build may report asm dev"). Only the shape is checked.
contains "asm --version prints a version" "asm " "$VERSION_OUT"
note "asm --version: $VERSION_OUT"
if HELP_OUT="$(C run --rm --no-deps app asm db copy --help 2>&1)"; then
  ok "docs: \$C run --rm --no-deps app asm db copy --help"
else
  fail "docs: asm db copy --help failed: $HELP_OUT"
fi
contains "copy --help lists --replace and --yes" "--yes" "$HELP_OUT"
step "docs: \$C stop app" C stop app
step "docs: \$C up -d db" C up -d db

# The -shm file is SQLite's shared-memory index, rewritten by any reader; data lives in .db and .db-wal.
sqlite_sums() {
  docker run --rm -v "$ROOT/data:/d:ro" alpine:3 sh -c 'cd /d && sha256sum another_s3_manager.db another_s3_manager.db-wal 2>/dev/null' 2>&1 || true
}
SUMS_BEFORE="$(sqlite_sums)"

# The docs' copy line is interactive by design ("check the counts before
# answering y"). CI has no TTY, so the literal line must refuse with exit 2 as
# documented under "Copy options and refusals"; then we copy with --yes.
set +e
COPY_OUT="$(C run --rm app asm db copy </dev/null 2>&1)"
COPY_RC=$?
set -e
check "docs copy line without a TTY refuses with exit 2 (documented)" 2 "$COPY_RC"
contains "refusal names TTY or --yes" "--yes" "$COPY_OUT"
note "docs block step '\$C run --rm app asm db copy' needs a TTY; CI continues with --yes"
set +e
COPY_OUT="$(C run --rm -T app asm db copy --yes </dev/null 2>&1)"
COPY_RC=$?
set -e
indent "$COPY_OUT"
check "asm db copy --yes exits 0" 0 "$COPY_RC"
contains "copy moved both users" "users 2" "$COPY_OUT"
contains "copy moved one role grant" "user_roles 1" "$COPY_OUT"
contains "copy moved the MCP token" "api_tokens 1" "$COPY_OUT"
check "SQLite file unchanged by the copy" "$SUMS_BEFORE" "$(sqlite_sums)"
[ "$COPY_RC" = 0 ] || die "copy failed; nothing to check on $ENGINE"
step "docs: \$C up -d" C up -d

echo "== Phase C: the moved install on $ENGINE"
wait_health "$BASE" "$ENGINE" C
check "running app still uses the published image" "$IMAGE" \
  "$(docker inspect -f '{{.Config.Image}}' "$(C ps -q app)")"
set +e
STATUS="$(C exec -T app asm db status 2>&1)"
STATUS_RC=$?
set -e
indent "$STATUS"
check "\$C exec app asm db status exits 0" 0 "$STATUS_RC"
DIALECT="$ENGINE"
if [ "$ENGINE" = postgres ]; then DIALECT=postgresql; fi
contains "asm db status shows $DIALECT" "database:  $DIALECT" "$STATUS"
contains "asm db status: schema is current" "$IMAGE_HEAD (up to date)" "$STATUS"
contains "asm db status counts the token" "api_tokens 1" "$STATUS"
check "user smoke is a row in the $ENGINE database" smoke \
  "$(db_query C "SELECT username FROM users WHERE username = 'smoke'" | tr -d '[:space:]')"

check "phase A admin cookie still valid (/api/me)" admin \
  "$(curl -s -b "$ADMIN_JAR" "$BASE/api/me" | jq -r '.username // empty')"
check "admin login with the old password" 200 "$(login "$BASE" "$ADMIN_JAR" admin "$ADMIN_PW")"
ADMIN_CSRF="$(csrf "$BASE" "$ADMIN_JAR")"
check "smoke login with the old password" 200 "$(login "$BASE" "$SMOKE_JAR" smoke "$SMOKE_PW")"
SMOKE_CSRF="$(csrf "$BASE" "$SMOKE_JAR")"

# Not $(...): mcp_init must set MCP_SESSION in this shell, not in a subshell.
mcp_init "$TOKEN" >"$WORK/mcp-init.json"
INIT="$(cat "$WORK/mcp-init.json")"
contains "phase A MCP token: initialize" '"serverInfo"' "$INIT"
OUT="$(mcp_tool "$TOKEN" 2 list_buckets "{\"role\":\"$ROLE\"}")"
contains "phase A MCP token: list_buckets sees '$BUCKET'" "$BUCKET" "$OUT"
OUT="$(mcp_tool "$TOKEN" 3 list_files "{\"role\":\"$ROLE\",\"bucket\":\"$BUCKET\"}")"
contains "phase A MCP token: list_files sees phase-a.txt" "phase-a.txt" "$OUT"
if grep -Fq '"isError":true' <<<"$OUT"; then fail "MCP list_files returned an error"; fi

# File operations as the non-admin user (role grant copied from SQLite).
LIST="$(curl -s -b "$SMOKE_JAR" "$BASE/api/buckets/$BUCKET/files?role=$ROLE")"
contains "smoke lists the bucket and sees phase-a.txt" "phase-a.txt" "$LIST"
check "smoke downloads phase-a.txt with the same content" "$PHASE_A_TEXT" \
  "$(curl -s -b "$SMOKE_JAR" "$BASE/api/buckets/$BUCKET/download?path=phase-a.txt&role=$ROLE")"
PHASE_C_TEXT="phase C $(openssl rand -hex 8)"
printf '%s' "$PHASE_C_TEXT" >"$WORK/phase-c.txt"
check "smoke uploads phase-c.txt" 200 "$(
  code -b "$SMOKE_JAR" -H "X-CSRF-Token: $SMOKE_CSRF" -X POST "$BASE/api/buckets/$BUCKET/upload" \
    -F "file=@$WORK/phase-c.txt" --form-string key=phase-c.txt --form-string "role=$ROLE"
)"
check "smoke downloads phase-c.txt with the same content" "$PHASE_C_TEXT" \
  "$(curl -s -b "$SMOKE_JAR" "$BASE/api/buckets/$BUCKET/download?path=phase-c.txt&role=$ROLE")"
check "smoke deletes phase-c.txt" 200 "$(
  code -b "$SMOKE_JAR" -H "X-CSRF-Token: $SMOKE_CSRF" -X DELETE \
    "$BASE/api/buckets/$BUCKET/files?path=phase-c.txt&role=$ROLE"
)"
LIST="$(curl -s -b "$SMOKE_JAR" "$BASE/api/buckets/$BUCKET/files?role=$ROLE")"
if grep -Fq 'phase-c.txt' <<<"$LIST"; then
  fail "phase-c.txt still listed after delete"
else
  ok "phase-c.txt gone after delete"
fi

# Write path on the server database, surviving a restart.
check "admin creates user smoke2 on $ENGINE" 200 "$(
  code -b "$ADMIN_JAR" -H "X-CSRF-Token: $ADMIN_CSRF" -X POST "$BASE/api/admin/users" \
    --form-string username=smoke2 --form-string "password=$SMOKE2_PW" \
    --form-string is_admin=false --form-string "allowed_roles=$ROLE" \
    --form-string must_change_password=false
)"
check "user smoke2 is a row in the $ENGINE database" smoke2 \
  "$(db_query C "SELECT username FROM users WHERE username = 'smoke2'" | tr -d '[:space:]')"
step "\$C restart app" C restart app
sleep 3
wait_health "$BASE" "$ENGINE after restart" C
check "smoke2 login after restart" 200 "$(login "$BASE" "$JAR" smoke2 "$SMOKE2_PW")"
check "smoke login after restart" 200 "$(login "$BASE" "$JAR" smoke "$SMOKE_PW")"
C logs --no-color app >"$LOG_DIR/phase-c-app.log" 2>&1 || true
check_logs "$ENGINE" "$LOG_DIR/phase-c-app.log"

# Free the runner before the fresh install (logs are saved first).
teardown C existing

echo "== Phase D: fresh install on $ENGINE (template + overlay from the start)"
# docs/quick-start.md "Docker Compose" steps 1-3, then docs/database.md "Set up Compose".
mkdir -p "$FRESH_DIR/docker"
cp "$ROOT/docker-compose.example.yml" "$FRESH_DIR/docker-compose.yml"
cp "$ROOT/$OVERLAY" "$FRESH_DIR/$OVERLAY"
FRESH_JWT="$(openssl rand -hex 32)"
FRESH_PW="Adm-$(openssl rand -hex 12)-F2"
# Step 1 says "pin a specific version": pin the image under test.
sed -i -e "s|image: ghcr.io/kruchenburger/another-s3-manager:latest|image: ${IMAGE}|" \
  -e "s|JWT_SECRET_KEY: change-me-to-a-long-random-secret|JWT_SECRET_KEY: ${FRESH_JWT}|" \
  -e "s|ADMIN_PASSWORD: change_me_pls|ADMIN_PASSWORD: ${FRESH_PW}|" \
  -e 's|"8080:8080"|"127.0.0.1:18082:8080"|' \
  -e 's|^\(      \)DATA_DIR: /app/data$|&\n\1COOKIE_SECURE: "false"|' \
  "$FRESH_DIR/docker-compose.yml"
for expected in "image: ${IMAGE}" "JWT_SECRET_KEY: ${FRESH_JWT}" "ADMIN_PASSWORD: ${FRESH_PW}" \
  '"127.0.0.1:18082:8080"' 'COOKIE_SECURE: "false"'; do
  grep -Fq -- "$expected" "$FRESH_DIR/docker-compose.yml" ||
    die "template docker-compose.example.yml no longer matches the quick-start steps ($expected)"
done
write_secrets "$WORK/asm-secrets"
if CONFIG_OUT="$(F config -q 2>&1)"; then
  ok "template + overlay is a valid compose file"
else
  fail "template + overlay: docker compose config failed: $CONFIG_OUT"
fi
# The docs line: docker compose -f docker-compose.yml -f docker/docker-compose.<engine>.yml up -d
step "docs: fresh install up -d" F up -d
wait_health "$FRESH_BASE" "fresh $ENGINE" F
check "fresh admin (seeded from ADMIN_PASSWORD) logs in" 200 "$(login "$FRESH_BASE" "$JAR" admin "$FRESH_PW")"
set +e
STATUS="$(F exec -T app asm db status 2>&1)"
STATUS_RC=$?
set -e
indent "$STATUS"
check "fresh: asm db status exits 0" 0 "$STATUS_RC"
contains "fresh: asm db status shows $DIALECT" "database:  $DIALECT" "$STATUS"
contains "fresh: schema is current" "$IMAGE_HEAD (up to date)" "$STATUS"
contains "fresh: exactly one user (admin)" "users 1" "$STATUS"
check "fresh: admin is a row in the $ENGINE database" admin \
  "$(db_query F "SELECT username FROM users WHERE username = 'admin'" | tr -d '[:space:]')"
F logs --no-color app >"$LOG_DIR/phase-d-app.log" 2>&1 || true
check_logs "fresh $ENGINE" "$LOG_DIR/phase-d-app.log"

echo
echo "db-image-smoke ($ENGINE): PASS=${PASS} FAIL=${FAIL}"
[ "$FAIL" = "0" ]
