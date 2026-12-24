---
title: "Where Another S3 Manager keeps its settings"
description: "Upgrade a config.json installation to ASM 2.0, change settings while ASM runs, back up the configuration key and recover when something is missing."
---

# Configuration

Storage roles and settings live in **one** place. ASM records which one at its
first 2.0 start:

|                            | Database mode (default)                          | Managed mode                                        |
| -------------------------- | ------------------------------------------------ | --------------------------------------------------- |
| Settings live in           | The ASM database                                 | Your `config.json`, which ASM never writes          |
| Change them with           | The admin pages or `asm config`                  | An edit of the file                                 |
| Takes effect               | At once                                          | At once, without a restart                          |
| Admin pages                | Editable                                         | Read-only                                           |
| Stored secrets             | Encrypted with the [key](#the-configuration-key) | As you wrote them, or [`${NAME}`](#managed-file)    |
| Chosen at first start when | `config.json` is writable or missing             | `config.json` is read-only, for example a ConfigMap |

Users, role grants, tokens and bans are in the database in both modes.
[s3manager environment roles](migrating-from-s3manager.md) come from the
environment in both modes and are never stored.

To see where you are:

```bash
docker compose exec app asm config status
```

The commands on this page are for Docker Compose with the service name `app`.
With plain Docker, use `docker exec -it <container> asm …`. With an
[overlay](database.md#set-up-compose), pass the same `-f` files every time. For
Kubernetes, see [the runbooks](#kubernetes).

Run them in Bash, in the directory of your `docker-compose.yml`. In Git Bash on Windows
run `export MSYS_NO_PATHCONV=1` first, or it rewrites paths such as `/app/data`.

## Wait for ASM to start

While ASM upgrades the database, `asm config` commands answer that the schema is not
up to date yet. `asm config status --wait` waits until ASM answers `GET /health`, which
it does only once its start is complete, then prints the status. It asks the ASM of its
own container, on `PORT` and `UVICORN_HOST`, so run it with `docker compose exec` or
`kubectl exec`, not with `docker compose run`. It waits 300 seconds, or the number you
give (`--wait 600`), and exits with code 3 if ASM has not answered by then.
If you run ASM from source with `PORT` or `UVICORN_HOST` in a `.env` file, set them in
the environment too: `asm` commands do not read that file.

## Upgrade from 1.x

1. [Back up](database.md#backups) the data directory, the database and `config.json`,
   wherever it is.
2. Keep the same volume and environment. Change the image tag to the new
   version and run `docker compose pull && docker compose up -d`.
3. Wait for the first start to finish: `docker compose ps` shows the container as
   `healthy`. Then run `docker compose exec app asm config status`, check the mode, and
   look for `unavailable role` and `Warning` lines. `asm config status --wait` does the
   waiting for you ([details](#wait-for-asm-to-start)). The first start can take a few
   minutes under a small CPU limit.
4. Open a bucket of every role.
5. [Back up](database.md#backups) again. The first start created `config.key`, and
   [you need it](#the-configuration-key) to read the credentials in the database.
6. Delete `config.json.migrated.bak`, which is beside the old `config.json`: it holds your
   credentials in plain text. If you upgraded, went back and upgraded again, there is also a
   `config.json.migrated.bak.2`. With the standard path, this deletes all of them:
   `docker compose exec app sh -c 'rm /app/data/config.json.migrated.bak*'`
   The log of the first start has a warning with the full path of the file.

The first start reads `config.json`, stores it in the database and renames the
file to `config.json.migrated.bak`. Users and grants stay as they are. From then
on **editing `config.json` changes nothing**.

Check these cases before you upgrade:

- **`config.json` is mounted read-only.** It stays in charge:
  [managed mode](#managed-file). Nothing is imported or renamed. To move such an
  installation into the database, see
  [the Kubernetes runbook](#move-a-configmap-installation-into-the-database).
- **`config.json` contains `data_dir` and `DATA_DIR` is not set.** If `data_dir` is not
  the directory of `config.json`, ASM stops and prints the `DATA_DIR=…` line to set.
  You can set it before the upgrade.
- **`ASM_DB_MIGRATE_ON_START=false`.** Stop ASM, run `asm db migrate` with the new
  image, then start it.
- **SSE-C roles.** The import approves a role when its `ASM_SSE_KEY_…` variable is
  set at that moment. Others wait for [an approval](encryption.md#approve-an-sse-c-role).
  A key that is set but not exactly 32 bytes stops the import.
- **Unusual values in the settings**, such as limits, link lifetimes, the password policy,
  lists of file extensions and MCP options. A file without `schema_version` keeps every
  setting that 1.8 could use, with the value 1.8 used, and the log says so. Only a setting
  that 1.8 could not work with stops the import, and the message names it.
- **An incomplete role**, for example one without its secret key, doesn't stop the upgrade.
  Only that role is unavailable, as in 1.x. The log names it: `role '…' is imported, but it
  can't be used: …`. Complete or delete it in **Admin Console → Roles**.
- **Storage on private addresses** (`http://minio:9000`) keeps working, with a
  warning. Read what that [allows and how to end it](endpoint-policy.md#upgraded-installations).
- **`config.json` is mounted as a single writable file.** ASM can't rename a
  mount. The log says `the original plaintext file could not be retired`. Remove
  the mount yourself.
- **`config.json` is missing at `S3_FILE_MANAGER_CONFIG`, but one is inside the
  application package.** The first start uses that one and logs a warning. Later ASM
  reads only the configured path. A read-only file in the package is followed until
  ASM starts with a usable one at the configured path.

If the file can't be imported, or the configuration key can't be read or created, ASM stops,
names the reason and leaves the file and the database as they are, so 1.8 still starts:
[messages at startup](#asm-does-not-start). To return to 1.8 later, see
[Going back](database.md#going-back).

Two rules are new in 2.0:

- A password reset, by an administrator or from the console, revokes the account's
  [personal MCP tokens](mcp.md#what-ends-a-connection). Create new ones after it.
- The sign-in policy under `auth` can only be changed by the operator:
  [Operator settings](#with-asm-config). Scripts that changed it through
  `/api/config` get `CONFIG_OPERATOR_ONLY`.

## Change settings

### On the admin pages

**Admin Console → Roles** and **Settings**. Two admins can't overwrite each
other: the second save is refused until that admin reloads.

**Download redacted config** on the Settings page leaves the credentials out. It is
good for review, not as a backup. Endpoint URLs stay as they are stored. If one may contain a
credential, the page warns `The download may contain credentials` and names the roles: treat
the file as a secret and correct those endpoints.

### With `asm config`

These commands work while ASM runs, and ASM follows the change without a restart:
`status`, `validate`, `export`, `apply`, `set` and `approve-sse`.

**Operator settings.** `mcp_oauth` and the sign-in policy under `auth`
(`auth.local_login` and everything under [`auth.oidc`](sso.md)) can't be changed
on the admin pages or through `/api/config`: a save that changes one of them is
refused. Removing a role on the admin pages still takes it out of the SSO mapping
rules. `asm config set` changes one setting of `mcp_oauth`, or
`auth.oidc.email_linking`; change the rest of `auth` with
[`export` and `apply`](#with-asm-config) as below. The value is JSON:

```bash
printf '"admins"' | docker compose exec -T app \
  asm config set /mcp_oauth/personal_tokens --value-json - --yes
printf 'true' | docker compose exec -T app \
  asm config set /auth/oidc/email_linking --value-json - --yes
```

The path is `/mcp_oauth`, `/mcp_oauth/<key>` or `/auth/oidc/email_linking`.
`/mcp_oauth` replaces the whole block.

**Everything at once.** Export and copy the file out:

```bash
docker compose exec app asm config export --output /tmp/settings.json &&
(umask 077; docker compose exec -T app cat /tmp/settings.json > settings.json)
```

Edit `settings.json`, then check and apply it:

```bash
docker compose exec -T app sh -c 'umask 077; cat > /tmp/new.json' < settings.json &&
docker compose exec app asm config validate --from /tmp/new.json &&
docker compose exec app asm config apply --from /tmp/new.json --if-generation 12
```

Clean up, **also when a command failed**. If you added credentials, they are in your
own copy too:

```bash
docker compose exec app rm -f /tmp/settings.json /tmp/new.json
rm -f settings.json
```

- `12` stands for the number that `export` printed as `Source generation`. It
  counts the saves. If somebody saved in between, `apply` refuses and changes
  nothing: export again. `--force` skips this check.
- `apply` **replaces the whole configuration**. A role that is not in the file is
  removed together with its grants, and a setting that is not in it returns to its
  default. The command lists the changes and asks first.
- A redacted export can go back into the same installation: a role with the same
  name keeps its stored credentials. A new or renamed role needs them in the file.
- A file with the credentials of an SSE-C role is refused while the `ASM_SSE_KEY_…`
  variable of that role is set but not exactly 32 bytes. Correct the variable and restart
  ASM first.
- A file with `"schema_version": 2`, such as an export, is checked like a save on the admin
  pages. A wrong setting refuses the whole file, and the message names it. A number written
  as text (`"12"`) is accepted.
- A 1.x `config.json` needs `--legacy`. It has no `schema_version`, so an empty
  `allowed_buckets` list means every bucket in it. In a file with
  `"schema_version": 2` the empty list means
  [No buckets](users-roles-permissions.md#give-someone-one-bucket).

**A complete copy with credentials**, for example to move to another installation:

```bash
docker compose exec app asm config export --include-secrets --output /tmp/full.json &&
(umask 077; docker compose exec -T app cat /tmp/full.json > full.json)
docker compose exec app rm -f /tmp/full.json
```

`full.json` is plain text. Store it like a password, and delete it when you no longer
need it.

### Commands that need ASM stopped

`switch-mode`, `rekey`, `recover` and `prepare-rollback`. Run them in a one-time
container with the same volume and environment:

```bash
docker compose stop app &&
docker compose run --rm --no-deps app asm config COMMAND
```

Start ASM again with `docker compose up -d` when you have read the result. If a command
in a block on this page fails, stop there and read its message. The `&&` at the end of a
line does that for you. ASM then stays stopped until you start it.

A command that asks for confirmation needs a terminal. In a script, add `--yes`;
without either it ends with exit code 2. Exit code 1 is a refusal.

## The configuration key

In database mode, secret access keys and KMS key IDs are encrypted; access key IDs
are not. ASM takes the key
from the first of these that is set:

1. `ASM_CONFIG_KEY_FILE`: path of a file with the key, for example a mounted secret.
2. `ASM_CONFIG_KEY`: the key itself.
3. `config.key` in `DATA_DIR`. ASM creates it when it first needs a key. Every
   upgraded installation in database mode gets one at its first 2.0 start.

A variable that is set but empty or wrong stops the start: ASM never falls through
to the next key. Managed mode needs no key.

<!-- prettier-ignore -->
!!! warning "Back up config.key together with the database"
    A database backup without its key has no usable storage credentials. This
    also concerns **PostgreSQL and MySQL**: the key is not in that database, it is
    in `DATA_DIR`. Keep `DATA_DIR` on a persistent volume, or pass the key with
    `ASM_CONFIG_KEY_FILE`. Otherwise the key is gone as soon as the container is
    recreated.

To keep the key in your secret store instead, put the content of `config.key` there
and set `ASM_CONFIG_KEY_FILE` to the mounted file. Restart ASM. A new installation
can start with a key of its own:

```bash
docker compose run --rm --no-deps app python -c \
  "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())"
```

### Replace the key

The key source may hold several keys, newest first, separated by spaces or lines.
These are the steps for `config.key`. ASM stays stopped until the last one.

**1. Stop ASM and check the key:**

```bash
docker compose stop app &&
docker compose run --rm --no-deps app asm config status
```

Go on only if it shows `key: available (config.key)`. Then
[back up](database.md#backups) the database and `config.key` together. This backup is the
way back if a later step goes wrong.

**2. Put a new key in front of the old one**, and encrypt the credentials with it:

```bash
docker compose run --rm --no-deps app sh -c 'cd /app/data && umask 077 &&
  python -c "from cryptography.fernet import Fernet; print(Fernet.generate_key().decode())" > config.key.new &&
  cat config.key >> config.key.new && mv config.key.new config.key' &&
docker compose run --rm --no-deps app asm config rekey
```

It worked if the command listed `Unreadable credentials: none`, you confirmed, and it
ended with `Stored configuration generation N.` **In any other case keep both keys**: the
old one is still in use. Correct the problem and run only `asm config rekey` again, not
the whole block: the new key is already in the file. ASM also works with both keys in the
file, so you can start it and finish later.

**3. Remove the old key, only after step 2 worked**, and check with the new key alone:

```bash
docker compose run --rm --no-deps app sh -c 'cd /app/data && umask 077 &&
  head -n 1 config.key > config.key.new && mv config.key.new config.key' &&
docker compose run --rm --no-deps app asm config status
```

It worked if it shows `key: available (config.key)` and no `unavailable role` that was not
there in step 1. If it shows `key: mismatch`, add the old key from the backup as the
second line again and repeat `asm config rekey`.

**4. Start ASM** and open a bucket of a role with stored credentials:

```bash
docker compose up -d
```

Back up the database with the new key. Keep the old key with the older backups: they can
only be read with it. `rekey` and `recover` write a log line that starts with
`Configuration key maintenance`, with the new generation and the number of credentials and
approvals concerned, never a key.

With `ASM_CONFIG_KEY_FILE` or `ASM_CONFIG_KEY` the steps are the same, but you edit the
keys in your secret or environment.

### If the key is lost

ASM starts. Roles with a stored access key or KMS key ID and all SSE-C roles stop
working, and
[access to private addresses kept by the upgrade](endpoint-policy.md#upgraded-installations)
is refused. Roles without stored credentials keep working. `asm config status`
shows `key: missing`, or `key: mismatch` when the key is a different one. ASM does
not create a new key over the old data.

**Restore the key if you can.** Nothing else is needed. If the key comes from a variable,
correct it and recreate the container. Otherwise put `config.key` from the backup into the
current directory and run:

```bash
docker compose exec -T app sh -c 'umask 077; cat > /app/data/config.key' < config.key &&
docker compose restart app
```

If the key is gone for good, start over with a new one. With `ASM_CONFIG_KEY_FILE`
or `ASM_CONFIG_KEY`, put a new key there first; otherwise the command creates
`config.key`. [Back up the database](database.md#backups) before, in case the old key
turns up. The command lists what can't be read and asks before it changes anything:

```bash
docker compose stop app &&
docker compose run --rm --no-deps app asm config recover &&
docker compose up -d
```

It worked if it ended with `Stored configuration generation N.` If it refused, ASM is still
stopped: read the message, then run `docker compose up -d`. Otherwise repair the roles:

1. Enter the credentials again in **Admin Console → Roles** for every role marked
   **Credentials unavailable**.
2. [Approve](encryption.md#approve-an-sse-c-role) every SSE-C role again.
3. If roles use private addresses, set
   [`ASM_ALLOWED_STORAGE_ORIGINS`](endpoint-policy.md#choose-a-mode): the access
   kept by the upgrade is gone.
4. Back up the new `config.key`.

## Managed file

`S3_FILE_MANAGER_CONFIG` names the file (in the image `/app/data/config.json`).
ASM reads it again when it changes. The admin pages show the settings and refuse
every save with `CONFIG_MANAGED`; users, grants and tokens are still managed there.

- **Credentials from the environment.** Write `${NAME}` as the whole value of
  `access_key_id`, `secret_access_key` or `sse_kms_key_id`. It is refused
  anywhere else. A changed variable needs a restart.
- **Empty bucket list.** Put `"schema_version": 2` at the top to make `[]` mean No
  buckets. Without it, `[]` means every bucket, as in 1.x.
- **Removing a role** from the file doesn't delete its grants. A role that comes
  back under the same name is available to the same users again.
- **SSE-C roles** need no approval: whoever writes the file is the operator.

The settings are checked too. A file with `"schema_version": 2` follows the same rules as a
save on the admin pages. One without it keeps what
[1.8 could use](#upgrade-from-1x).

An export always has `"schema_version": 2`. If it carries a value from 1.x that the admin
pages refuse, such as an upload limit below 1 KB, a switch of the mode or another
installation refuses the file and names the setting. Nothing is changed; correct the value in
the file and repeat the command.

A file that is missing or wrong, also one with a single invalid setting, is never replaced
by defaults or older settings.
Sign-in and everything that needs the settings answer 503 until the file is
correct again; then ASM continues without a restart. `GET /health` stays `ok`, so
check the file before you deploy it:

```bash
docker compose exec -T app sh -c '
  umask 077
  file=$(mktemp) || exit 1
  cat > "$file" && asm config validate --managed --from "$file"
  result=$?
  rm -f "$file"
  exit $result' < config.json
```

It prints `The configuration file is valid.`, or the reason, and the copy in the container
is deleted in both cases. On Kubernetes, begin the command with
`kubectl exec -i deploy/asm -- sh -c` instead.

## Choose or switch the mode

`ASM_CONFIG_MODE` is `auto` (default), `database` or `managed`. At the first 2.0
start it chooses the mode. Later it only confirms the recorded mode: another value
stops the start. `database` imports a read-only `config.json` once, then
ignores it and never renames it.

To switch an installation that already runs 2.0, stop ASM, run the command, set
`ASM_CONFIG_MODE` to the new mode and start.

**From the file to the database.** The file must still be readable.

**First, if roles use private addresses, add
[`ASM_ALLOWED_STORAGE_ORIGINS`](endpoint-policy.md#choose-a-mode)** with their origins to
the environment in `docker-compose.yml`, and keep it there. The database mode refuses
other private addresses. The switch itself refuses only an IP address: a host name such as
`minio` passes it, and then the first request for a bucket fails. Leave `ASM_CONFIG_MODE`
as it is for now.

Then export the file and switch. If the file uses `${NAME}`, the first command writes the
real values:

```bash
docker compose stop app &&
docker compose run --rm --no-deps app asm config export \
  --include-secrets --resolve-references --output /app/data/import.json &&
docker compose run --rm --no-deps app asm config switch-mode database --from /app/data/import.json
```

Delete the file with the credentials, **also when the switch failed**:

```bash
docker compose run --rm --no-deps app rm -f /app/data/import.json
```

If the command said `Switched to database mode`, set `ASM_CONFIG_MODE=database`. If not,
leave `ASM_CONFIG_MODE` alone: the file is still in charge. In both cases run
`docker compose up -d`.

After the switch, [approve](encryption.md#approve-an-sse-c-role) SSE-C roles and open a
bucket of every role. [Back up](database.md#backups) the database with `config.key`, which
the switch may have created. Then remove the old file and its mount: ASM ignores it, and it
may hold credentials.

**From the database to a file.** `--from` must be the file that
`S3_FILE_MANAGER_CONFIG` names. The export never overwrites, so move an old file at that
path away first. This uses the standard path:

```bash
docker compose stop app &&
docker compose run --rm --no-deps app asm config export --include-secrets --output /app/data/config.json &&
docker compose run --rm --no-deps app asm config switch-mode managed --from /app/data/config.json
```

If the command said `Switched to managed mode`, set `ASM_CONFIG_MODE=managed` and run
`docker compose up -d`. The file is now your configuration, with credentials in plain
text.

If the export said `Wrote /app/data/config.json.` but the switch failed, delete the new
file, leave `ASM_CONFIG_MODE` alone and start ASM again:

```bash
docker compose run --rm --no-deps app rm -f /app/data/config.json &&
docker compose up -d
```

After the switch the settings are deleted from the database, grants stay. On an installation that
was upgraded from 1.x this also
[allows private storage addresses again](endpoint-policy.md#upgraded-installations).

## Kubernetes

Run one replica with the `Recreate` strategy and a persistent volume at `DATA_DIR`,
in both modes and with every database.

**Check the cluster first.** The `kubectl` commands in these docs use your current context
and namespace, and a Deployment named `asm`. The first command marks the current context
with `*` and shows its namespace. The others choose them:

```bash
kubectl config get-contexts
kubectl config use-context CONTEXT
kubectl config set-context --current --namespace=NAMESPACE
```

### ConfigMap in managed mode

Keep the file in a ConfigMap and the secrets in a Secret:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: asm-config
data:
  config.json: |
    {
      "schema_version": 2,
      "roles": [
        {
          "name": "reports",
          "type": "s3_compatible",
          "endpoint_url": "https://objects.example.org",
          "access_key_id": "${REPORTS_ACCESS_KEY_ID}",
          "secret_access_key": "${REPORTS_SECRET_ACCESS_KEY}",
          "allowed_buckets": ["reports"]
        }
      ]
    }
```

```yaml
# Deployment, spec.template.spec
containers:
  - name: app
    env:
      - name: ASM_CONFIG_MODE
        value: managed
      - name: DATA_DIR
        value: /app/data
      - name: S3_FILE_MANAGER_CONFIG
        value: /config/config.json
    envFrom:
      - secretRef:
          name: asm-storage # REPORTS_ACCESS_KEY_ID, REPORTS_SECRET_ACCESS_KEY
    volumeMounts:
      - name: data
        mountPath: /app/data
      - name: config
        mountPath: /config
        readOnly: true
volumes:
  - name: data
    persistentVolumeClaim:
      claimName: asm-data
  - name: config
    configMap:
      name: asm-config
```

- Mount the directory, not a single file with `subPath`: Kubernetes doesn't update
  `subPath` mounts.
- A changed ConfigMap reaches the pod after a short delay, and ASM follows it. A
  changed Secret needs `kubectl rollout restart deployment/asm`.
- To upgrade an existing ConfigMap installation from 1.x, change the image. The
  same file keeps working, also without `schema_version` and with credentials in it.

### Probes

ASM starts listening only when its start is complete: the database is upgraded and the
configuration is loaded. So `GET /health` also works as a readiness probe.

```yaml
# Deployment, spec.template.spec
containers:
  - name: app
    startupProbe:
      httpGet:
        path: /health
        port: 8080
      periodSeconds: 5
      failureThreshold: 60 # up to 5 minutes to start
    readinessProbe:
      httpGet:
        path: /health
        port: 8080
      periodSeconds: 10
    livenessProbe:
      httpGet:
        path: /health
        port: 8080
      periodSeconds: 10
      failureThreshold: 3
```

Keep the `startupProbe`. The first start after an upgrade migrates the database, and a
small CPU limit makes every start slow. A `livenessProbe` without a `startupProbe` can
kill the pod in the middle of the migration, again and again. Raise `failureThreshold`
of the `startupProbe` for a large database or a very small CPU limit.

The paths stay the same when ASM [serves under a path prefix](path-prefix.md).

### Run commands with ASM stopped

Give the container another command, so that the pod has the same volumes and
environment but ASM doesn't run. In the Deployment, take the probes out for this
time and add:

```yaml
command: ["sleep", "infinity"]
```

Apply it and wait until the old pod is gone:

```bash
kubectl rollout status deployment/asm
```

Then run the commands with `kubectl exec -it deploy/asm -- asm …`, and restore the
manifest afterwards. Commands that work on a running ASM need no such step.

### Move a ConfigMap installation into the database

Upgrade to 2.0 first and [back up](database.md#backups). Then change the Deployment:

- Stop ASM [as above](#run-commands-with-asm-stopped). Keep the ConfigMap and the Secret,
  and leave `ASM_CONFIG_MODE` as it is for now.
- If roles use private addresses, add
  [`ASM_ALLOWED_STORAGE_ORIGINS`](endpoint-policy.md#choose-a-mode) with their origins **in
  the same change**, and keep it. The switch refuses only an IP address that is not listed.
  A host name such as `minio` passes it, and then the first request for a bucket fails.

After the rollout, export the file with its real credentials, and switch:

```bash
kubectl exec -it deploy/asm -- asm config export \
  --include-secrets --resolve-references --output /app/data/import.json &&
kubectl exec -it deploy/asm -- asm config switch-mode database --from /app/data/import.json
```

Delete the file with the credentials, **also when the switch failed**:

```bash
kubectl exec deploy/asm -- rm -f /app/data/import.json
```

If it did not say `Switched to database mode`, restore the manifest and stay in managed
mode. Otherwise:

1. In the Deployment set `ASM_CONFIG_MODE` to `database`.
2. Take `S3_FILE_MANAGER_CONFIG`, the ConfigMap and the storage Secret out of the
   Deployment. Keep `DATA_DIR` and the `ASM_SSE_KEY_…` variables, also when they came from
   that Secret. Restore command and probes, and apply the Deployment.
3. Check `kubectl exec deploy/asm -- asm config status`,
   [approve](encryption.md#approve-an-sse-c-role) SSE-C roles, and open a bucket of
   every role.
4. Back up `/app/data/config.key` with the database.
5. Delete the ConfigMap, and the Secret if nothing else uses it.

Still on 1.x? Set `ASM_CONFIG_MODE=database` in the same rollout as the new image:
the first start imports the ConfigMap once and leaves it untouched. This needs
real credentials in the file, not `${NAME}`.

## When something is wrong

Start with `asm config status` and the log. Each refusal to start is one
`CRITICAL` entry.

### ASM does not start

| Message                                                                                 | What to do                                                                                                                                                                                                                                               |
| --------------------------------------------------------------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `The configuration file is read-only, but this database uses database mode.` …          | The settings are in the database, but a read-only `config.json` is mounted. To keep the database, set `ASM_CONFIG_MODE=database` or remove the mount. To follow the file, [switch the mode](#choose-or-switch-the-mode) with the command in the message. |
| `ASM_CONFIG_MODE=… differs from the recorded mode, …`                                   | Set `ASM_CONFIG_MODE` to the recorded mode, as the message says. To really change it, [switch](#choose-or-switch-the-mode): the message names the command, and `FILE` in it is a complete export.                                                        |
| `Managed mode requires a readable configuration file.` `File: …`                        | First start in managed mode without its file. Mount the file there, or correct `S3_FILE_MANAGER_CONFIG`.                                                                                                                                                 |
| `The configuration file … cannot be read (…). Nothing was imported.` …                  | Make the file readable for the user ID 1001.                                                                                                                                                                                                             |
| `The configuration file … cannot be imported: …`                                        | The line names the field, and the role if it belongs to one. Correct it in `config.json` and start again. 1.8 still starts with the same data.                                                                                                                                     |
| `The managed configuration file …: …`                                                   | The [encryption settings of a role](encryption.md#what-asm-refuses) or a role name in the managed file are not allowed. Correct the file or the variable.                                                                                                |
| `The configuration's data_dir differs from the resolved data directory.` … `DATA_DIR=…` | ASM can't tell which of two directories holds your data. Set the `DATA_DIR` line that it prints.                                                                                                                                                         |
| `The data directory … holds an ASM installation (…), but ASM cannot write to it.` …     | Restore the write access for user ID 1001, or set `DATA_DIR` to the directory ASM should use. ASM doesn't start empty in another directory.                                                                                                              |
| `The configuration key can't be used. ASM_CONFIG_KEY_FILE: …`                           | The variable is set, but the file is missing, empty or not a key. Correct it. [More](#the-configuration-key)                                                                                                                                             |
| `The configuration key could not be created in the data directory (…)` …                | Make `DATA_DIR` writable for user ID 1001, or set `ASM_CONFIG_KEY_FILE` to a key you created.                                                                                                                                                            |

Most of these refusals come before ASM changes the database, so 1.8 still starts. If the
first start stopped later, the message adds
`The database schema is already upgraded, so ASM 1.8 does not start on it.`
and the commands that go back. See
[After a failed first start](database.md#after-a-failed-first-start).

### ASM runs, but something doesn't work

| What you see                                                                                                                                                 | What to do                                                                                                                                                                                |
| ------------------------------------------------------------------------------------------------------------------------------------------------------------ | ----------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| 503 `Configuration is temporarily unavailable. Try again after the operator restores it.`                                                                    | The managed file can't be read. The log names its path and the reason: `The managed configuration file … can't be used, so nothing that needs it works: …`. Restore the file; no restart. |
| 503 `Configuration is invalid and was not applied: …`                                                                                                        | The managed file has an error, for example an invalid setting. The message names the field, the log also the path. Correct the file; no restart.                                                                                                        |
| `Stored storage credentials can't be read: the configuration key is missing or doesn't match.` or **Credentials unavailable** on every role with credentials | [The key is lost or wrong](#if-the-key-is-lost).                                                                                                                                          |
| **Credentials unavailable** on one role                                                                                                                      | Enter the credentials of that role again.                                                                                                                                                 |
| **Operator approval required** on an SSE-C role                                                                                                              | [Approve the role](encryption.md#approve-an-sse-c-role).                                                                                                                                  |
| `ASM_SSE_KEY_… is not set. Set it (exactly 32 bytes) and restart ASM`                                                                                        | Set the variable of the role and recreate the container.                                                                                                                                  |
| `A configuration file is present but is not being followed.` …                                                                                               | Database mode ignores `config.json`. Delete the file, or bring its content in with [`asm config apply`](#with-asm-config).                                                                |
| `ENDPOINT_NOT_ALLOWED`                                                                                                                                       | [Storage endpoint policy](endpoint-policy.md).                                                                                                                                            |
| The log says `This installation already has accounts, but there is no configuration file`                                                                    | The upgrade didn't find `config.json`, so there are no roles yet. Users and grants were kept. [Apply](#with-asm-config) the old file with `--legacy`.                                     |
