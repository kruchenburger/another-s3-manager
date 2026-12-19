#!/usr/bin/env bash
# First start of this version with real images (ci.yml, build-check job). Three installations:
#
#   upgrade  a volume written by ASM 1.8.0, then the same command with only the image changed:
#            config.json is imported, the private MinIO endpoint keeps working;
#   managed  the same, with config.json mounted read-only: the file stays the authority;
#   fresh    an empty volume: strict defaults, no key until a secret is stored.
#
# Usage: bash scripts/ci/upgrade-check.sh <image>
# Remote CI only: it starts containers. Prints no password, token or cookie.
set -euo pipefail

image=${1:?usage: upgrade-check.sh <image>}
# Pinned: the last release that keeps its settings in config.json.
previous=ghcr.io/kruchenburger/another-s3-manager:1.8.0
root=$(cd "$(dirname "$0")/../.." && pwd)
base=http://127.0.0.1:8080
work=$(mktemp -d)
jar="$work/cookies"
network=asm-upgrade
volumes=()

cleanup() {
  docker rm -f asm-upgrade asm-upgrade-minio >/dev/null 2>&1 || true
  if [ "${#volumes[@]}" -gt 0 ]; then docker volume rm "${volumes[@]}" >/dev/null 2>&1 || true; fi
  docker network rm "$network" >/dev/null 2>&1 || true
  rm -rf "$work"
}
trap cleanup EXIT

fail() {
  echo "::error::$1"
  docker logs asm-upgrade 2>&1 | tail -n 40 || true
  exit 1
}
ok() { echo "ok: $1"; }

ADMIN_PASSWORD="Admin-$(openssl rand -hex 18)-1"
export ADMIN_PASSWORD
member_password="Member-$(openssl rand -hex 18)-1"
secret="minio-$(openssl rand -hex 12)"
echo "::add-mask::$secret"

new_volume() { # sets $volume; not a subshell, cleanup needs the list
  volume=$(docker volume create)
  volumes+=("$volume")
}
start() { # start <image> [docker option...]
  local run=$1
  shift
  docker rm -f asm-upgrade >/dev/null 2>&1 || true
  docker run -d --name asm-upgrade --network "$network" -p 127.0.0.1:8080:8080 -v "$volume:/app/data" \
    -e ADMIN_PASSWORD -e COOKIE_SECURE=false "$@" "$run" >/dev/null
  curl -fsS --retry 30 --retry-delay 1 --retry-all-errors --max-time 5 "$base/health" >/dev/null ||
    fail "$run did not become healthy"
}
login() { # login <user> <password>; sets $csrf
  curl -fsS -c "$jar" --data-urlencode "username=$1" --data-urlencode "password=$2" "$base/api/login" >/dev/null ||
    fail "$1 cannot sign in"
  csrf=$(curl -fsS -b "$jar" "$base/api/me" | jq -er .csrf_token)
}
save() { # save <json>  -> prints the HTTP status; the answer is in $work/answer
  curl -s -o "$work/answer" -w '%{http_code}' -b "$jar" -H "X-CSRF-Token: $csrf" \
    --json "$1" "$base/api/config"
}
expect_config() { # expect_config <what> <jq filter>
  curl -fsS -b "$jar" "$base/api/config" >"$work/config"
  jq -e "$2" "$work/config" >/dev/null || fail "$1: $(jq -c 'del(.roles)' "$work/config")"
  ok "$1"
}
expect_storage() { # expect_storage <what>
  curl -fsS -b "$jar" "$base/api/buckets/upgrade/files?role=minio" | grep -Fq hello.txt ||
    fail "$1: the MinIO role does not list its bucket"
  ok "$1"
}
logged() { # logged <text>; through a file: with pipefail, grep -q closing the pipe early would read as "absent"
  docker logs asm-upgrade >"$work/log" 2>&1
  grep -Fq -- "$1" "$work/log"
}
in_volume() { # in_volume <shell command>
  docker run --rm -v "$volume:/app/data" --entrypoint sh "$image" -c "$1"
}

minio=$(grep -m1 -o 'cgr.dev/chainguard/minio@sha256:[0-9a-f]*' "$root/docker/docker-compose.minio.yml")
mc=$(grep -m1 -o 'cgr.dev/chainguard/minio-client@sha256:[0-9a-f]*' "$root/docker/docker-compose.minio.yml")
docker network create "$network" >/dev/null
docker run -d --name asm-upgrade-minio --network "$network" --network-alias minio \
  -e MINIO_ROOT_USER=upgrade -e MINIO_ROOT_PASSWORD="$secret" "$minio" server /data >/dev/null
docker run --rm --network "$network" -e SECRET="$secret" --entrypoint /bin/sh "$mc" -c '
  for _ in 1 2 3 4 5 6 7 8 9 10; do mc alias set local http://minio:9000 upgrade "$SECRET" >/dev/null 2>&1 && break; sleep 2; done
  mc mb local/upgrade && echo hello > /tmp/hello.txt && mc cp /tmp/hello.txt local/upgrade/hello.txt' >/dev/null

settings=$(jq -cn --arg secret "$secret" '{roles: [
  {name: "minio", type: "s3_compatible", endpoint_url: "http://minio:9000", addressing_style: "path",
   region: "us-east-1", access_key_id: "upgrade", secret_access_key: $secret, allowed_buckets: ["upgrade"]},
  {name: "everything", type: "default", allowed_buckets: []}], max_file_size: 23456789}')

echo "== upgrade: the data of 1.8.0, only the image changes"
new_volume
start "$previous"
login admin "$ADMIN_PASSWORD"
[ "$(save "$settings")" = 200 ] || fail "1.8.0 refused the settings"
curl -fsS -b "$jar" -H "X-CSRF-Token: $csrf" --data-urlencode username=member \
  --data-urlencode "password=$member_password" --data-urlencode must_change_password=false \
  --data-urlencode allowed_roles=minio "$base/api/admin/users" >/dev/null
expect_storage "1.8.0 lists the private MinIO"
start "$image"
login admin "$ADMIN_PASSWORD"
expect_config "config.json was imported, private storage still allowed" '
  .schema_version == 2 and .generation == "1" and .is_read_only == false and .max_file_size == 23456789 and
  .configuration.mode == "database" and .configuration.endpoint_policy == "compatible" and
  any(.roles[]; .name == "minio" and .available and .allowed_buckets == ["upgrade"]) and
  any(.roles[]; .name == "everything" and .allowed_buckets == null)'
logged 'Access to private and loopback addresses was preserved' ||
  fail "no warning about the preserved access to private addresses"
login member "$member_password"
expect_storage "the member keeps the role, and MinIO works without ASM_ALLOWED_STORAGE_ORIGINS"
in_volume 'test ! -e /app/data/config.json && test "$(stat -c %a /app/data/config.json.migrated.bak)" = 600 &&
  test "$(stat -c %a /app/data/config.key)" = 600' || fail "config.json was not retired"
in_volume "cat /app/data/another_s3_manager.db*" >"$work/database"
if grep -aFq "$secret" "$work/database"; then
  fail "the database holds a plaintext credential"
fi
if logged "$secret"; then fail "the log holds a credential"; fi
ok "the file was retired and the credential is encrypted"
start "$image"
login admin "$ADMIN_PASSWORD"
expect_config "a second start changes nothing" '.generation == "1" and .max_file_size == 23456789'
login member "$member_password"
expect_storage "the stored credential still opens"

echo "== managed: the same with a read-only config.json"
new_volume
printf '%s' "$settings" >"$work/managed.json"
chmod 644 "$work/managed.json"
before=$(sha256sum "$work/managed.json")
# The mount is outside DATA_DIR, as a ConfigMap is.
mount=(-v "$work/managed.json:/config/config.json:ro" -e S3_FILE_MANAGER_CONFIG=/config/config.json -e DATA_DIR=/app/data)
chmod 755 "$work"
start "$previous" "${mount[@]}"
login admin "$ADMIN_PASSWORD"
expect_storage "1.8.0 lists the private MinIO"
start "$image" "${mount[@]}"
login admin "$ADMIN_PASSWORD"
expect_config "the file stays the authority" '
  .schema_version == 2 and .generation == null and .is_read_only and .max_file_size == 23456789 and
  .configuration.mode == "managed"'
expect_storage "private storage still works"
[ "$(save '{"schema_version": 2, "roles": []}')" = 403 ] || fail "a web save over the managed file was not refused"
jq -e '.detail.code == "CONFIG_MANAGED"' "$work/answer" >/dev/null || fail "a web save was refused for another reason"
[ "$before" = "$(sha256sum "$work/managed.json")" ] || fail "the managed file changed"
in_volume 'test ! -e /app/data/config.key' || fail "managed mode created a configuration key"
ok "web saves are refused and the file is untouched"

echo "== fresh: an empty volume"
new_volume
start "$image"
login admin "$ADMIN_PASSWORD"
expect_config "new installations are strict" '
  .generation == "1" and .configuration.mode == "database" and .configuration.endpoint_policy == "strict"'
in_volume 'test ! -e /app/data/config.key' || fail "a key was created without a secret to protect"
private=$(jq -c '{schema_version: 2} + . | .roles[0].endpoint_url = "http://10.0.0.5:9000"' <<<"$settings")
[ "$(save "$private")" = 422 ] || fail "a new installation accepted a private address"
# A save looks up no host name: the connection is what is refused.
[ "$(save "$(jq -c '{schema_version: 2} + .' <<<"$settings")")" = 200 ] || fail "the settings were refused: $(cat "$work/answer")"
status=$(curl -s -o "$work/answer" -w '%{http_code}' -b "$jar" "$base/api/buckets/upgrade/files?role=minio")
[ "$status" -ge 400 ] && logged 'Storage endpoint refused' ||
  fail "a new installation connected to private storage"
ok "private storage is refused"
start "$image" -e ASM_ALLOWED_STORAGE_ORIGINS=http://minio:9000
login admin "$ADMIN_PASSWORD"
[ "$(save "$(jq -c '{schema_version: 2} + .' <<<"$settings")")" = 200 ] ||
  fail "a listed origin was refused: $(cat "$work/answer")"
expect_storage "a listed origin works"
in_volume 'test "$(stat -c %a /app/data/config.key)" = 600' || fail "the stored secret has no key"
ok "fresh installation"
