---
title: "Use PostgreSQL or MySQL"
description: "Choose an ASM database, move users and tokens from SQLite, check the schema and recover an earlier installation."
---

# Use PostgreSQL or MySQL

Stay on **SQLite** if you have a persistent local volume and want one
container. Choose a server database if you already manage backups and access
there. The same ASM image includes both server drivers.

Run **one ASM instance** per database. [Move jobs](folders-and-move.md) live in
memory. Keep `DATA_DIR` on a persistent volume even with a server database: it
holds the [configuration key](configuration.md#the-configuration-key), without which
the stored credentials can't be read, and the generated `jwt_secret`. Objects
stay in S3.

## Upgrade from 1.8.x

Follow [Upgrade from 1.x](configuration.md#upgrade-from-1x): 2.0 moves the settings
from `config.json` into this database. The schema gets one internal table
(`c200a001`) on every engine. Accounts, tokens and connected MCP apps are
untouched.

Back up first. 1.8.x refuses to start on the new schema: to return to it, see
[Going back](#going-back).

## Upgrade from 1.7.x

The same steps. The upgrade also adds the table `oauth_grants`, for MCP apps that
users connect by signing in.

Before 1.7 the steps are the same too. `users.json` and `bans.json` of a pre-1.0
installation are imported only on SQLite, both or not at all. If a file can't be
read, ASM names it and does not start: fix or delete that file. A server
installation warns and leaves the files alone, so start ASM once on SQLite with
both URL variables unset, then [copy](#move-from-sqlite).

Setting a database URL on an existing installation selects a different, empty
database. [Copy the data](#move-from-sqlite) first.

## Choose a database

| Engine           | Requirements                                                            | Accepted URL prefixes                                       |
| ---------------- | ----------------------------------------------------------------------- | ----------------------------------------------------------- |
| SQLite (default) | Writable local file                                                     | `sqlite:///relative/path.db`, `sqlite:////absolute/path.db` |
| PostgreSQL       | 15 or newer, `UTF8`                                                     | `postgresql://`, `postgres://`, `postgresql+psycopg://`     |
| MySQL            | 8.4 or newer, InnoDB for every table, `innodb_page_size` at least 16384 | `mysql://`, `mysql+pymysql://`                              |

ASM refuses MariaDB, MySQL 8.0 and PostgreSQL 14 at startup. For a new
server installation, provide an empty database and an account that can create
and own its schema objects. On first start ASM creates and verifies the
tables. It seeds `admin` from `ADMIN_PASSWORD` on first use.

| Variable                  | Behaviour                                                                                                                                                        |
| ------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| `DATABASE_URL`            | Unset or empty selects `<DATA_DIR>/another_s3_manager.db`. An invalid URL stops startup.                                                                         |
| `DATABASE_URL_FILE`       | Path to a UTF-8 file containing the URL. Takes precedence over `DATABASE_URL`. Trailing newlines are removed. A missing, unreadable or empty file stops startup. |
| `ASM_DB_MIGRATE_ON_START` | `true` (default) creates or upgrades the schema. `false` only checks it. These are the only accepted values.                                                     |
| `SQLITE_JOURNAL_MODE`     | SQLite only. Defaults to `wal`. Use `delete` if the filesystem cannot support WAL.                                                                               |

Include a host and database name in server URLs. The default ports are
5432 for PostgreSQL and 3306 for MySQL. Percent-encode special characters
in the password. Prefer a mounted secret so the URL stays out of command
history.

| Engine     | Allowed query parameters                                                                    |
| ---------- | ------------------------------------------------------------------------------------------- |
| PostgreSQL | `sslmode`, `sslrootcert`, `sslcert`, `sslkey`, `connect_timeout`, `application_name`        |
| MySQL      | `ssl_ca`, `ssl_cert`, `ssl_key`, `ssl_check_hostname`, `connect_timeout`, `charset=utf8mb4` |
| SQLite     | None                                                                                        |

Unknown, repeated or empty parameters are refused. MySQL always uses
`utf8mb4`. For PostgreSQL, unset `PGHOSTADDR`, `PGSERVICE` and `PGSERVICEFILE`.
ASM refuses to start if any of the three is set, even to an empty value.

## Set up Compose

Use your existing `docker-compose.yml` and project name so the app keeps its
data volume. For a new installation, complete steps 1–3 of the
[Compose quick start](quick-start.md#docker-compose). Choose **one** overlay
and save it in a `docker/` subdirectory beside `docker-compose.yml`.
Each adds a `db` service with its own named volume and no published port.
The app waits for the database health check. Each overlay sets
`DATABASE_URL_FILE=/run/secrets/database_url` for both the app and CLI.

Create the following files **once**, relative to the directory containing
`docker-compose.yml`. Keep `../asm-secrets/` private and outside version
control. Use a fresh random password (for example, generate one with
`openssl rand -hex 32`) in place of `PASSWORD` in both files for your engine.
The URL file contains one line. Make it readable by the app's UID 1001 and
make the password files readable by the database container.

| Overlay                                                                                                        | File                                 | Contents                                |
| -------------------------------------------------------------------------------------------------------------- | ------------------------------------ | --------------------------------------- |
| [PostgreSQL](https://github.com/kruchenburger/another-s3-manager/blob/main/docker/docker-compose.postgres.yml) | `../asm-secrets/postgres-password`   | Raw password                            |
| PostgreSQL                                                                                                     | `../asm-secrets/postgres-url`        | `postgresql://asm:PASSWORD@db:5432/asm` |
| [MySQL](https://github.com/kruchenburger/another-s3-manager/blob/main/docker/docker-compose.mysql.yml)         | `../asm-secrets/mysql-password`      | Raw password                            |
| MySQL                                                                                                          | `../asm-secrets/mysql-url`           | `mysql://asm:PASSWORD@db:3306/asm`      |
| MySQL                                                                                                          | `../asm-secrets/mysql-root-password` | A separate random root password         |

The PostgreSQL overlay uses the image's initial superuser for a dedicated
database server. For a shared server, use a separate account limited to the
ASM database and the external server setup below.

For a **new installation only**, run the line for your engine. Keep the same
pair of `-f` arguments for later Compose commands.

```bash
docker compose -f docker-compose.yml -f docker/docker-compose.postgres.yml up -d
```

```bash
docker compose -f docker-compose.yml -f docker/docker-compose.mysql.yml up -d
```

For an existing external server, skip the overlay. Use the three commented
secret blocks in the self-hosting template and put the full URL in
`../asm-secrets/database-url`.

## Move from SQLite

**Upgrade first.** The SQLite installation must already run the version you copy
with. Coming from 1.x, start the new version once on SQLite and check it, then
move.

Wait for moves to finish and [back up ASM](#backups). Keep the same `DATA_DIR`
volume: the copied credentials can only be read with the same
[configuration key](configuration.md#the-configuration-key). Also keep
`JWT_SECRET_KEY` (or `<DATA_DIR>/jwt_secret`), `COOKIE_SECURE` and the base path
unchanged so web sessions and MCP tokens keep working.

Prepare the [Compose secrets](#set-up-compose). Pin the image in
`docker-compose.yml` to the version that runs now, and use it for the copy and the
start. With the repository's source-based Compose file, check out the release and
**replace `$C pull app` with `$C build app`**. A local build may report `asm dev`.

Run the block for your engine in Bash. Check the target and counts before
answering `y`. The last step runs only after a successful copy.

### PostgreSQL

```bash
C="docker compose -f docker-compose.yml -f docker/docker-compose.postgres.yml"
$C pull app &&
  $C run --rm --no-deps app asm --version &&
  $C run --rm --no-deps app asm db copy --help &&
  $C stop app &&
  $C up -d db &&
  $C run --rm app asm db copy &&
  $C up -d
```

### MySQL

```bash
C="docker compose -f docker-compose.yml -f docker/docker-compose.mysql.yml"
$C pull app &&
  $C run --rm --no-deps app asm --version &&
  $C run --rm --no-deps app asm db copy --help &&
  $C stop app &&
  $C up -d db &&
  $C run --rm app asm db copy &&
  $C up -d
```

On success, check `$C exec app asm db status` and sign in. The SQLite file
stays unchanged. Use `$C` instead of `docker compose` from now on. If the copy failed, ASM
is stopped: `docker compose up -d` without the overlay starts it on SQLite again.

If you started ASM on the server first, it may already contain an admin.
Stop ASM, inspect the target and back it up. Only if you intend to delete
all existing target data, repeat the copy step with ASM stopped:
`$C run --rm app asm db copy --replace`. Check the counts and the stored
configuration named in the prompt before confirming. Run `$C up -d` only after the copy succeeds.

### Copy options and refusals

```text
asm db copy [--from <sqlite path>] [--to <URL>] [--replace] [--yes]
```

Run with ASM stopped. The command copies users, grants, bans, tokens, SSO
identities, unexpired login-ledger rows and the stored configuration from SQLite
into a server database. In [managed mode](configuration.md#managed-file) the
settings stay in your file.
**Connected MCP apps are not copied**: users connect them again after the
move. `--replace` also deletes the target's connected apps.

- `--from` defaults to `<DATA_DIR>/another_s3_manager.db`. For a custom
  SQLite path, pass the path visible inside the container. The source must be
  at `c200a001`. ASM opens one read-only snapshot including committed WAL data
  and creates no files next to it. If anything commits to the source during the
  copy (ASM still running), the copy is rolled back.
- `--to` defaults to `DATABASE_URL_FILE` or `DATABASE_URL`. The Compose
  examples pass the URL through the mounted secret.
- **`--replace` deletes the existing data and configuration in the target.** The
  prompt shows what will be deleted. ASM rechecks them under the writer lock.
- `--yes` skips confirmation. Without a TTY and without `--yes`, the command
  exits with code 2.

Preflight checks text lengths (and, for MySQL, the byte limit of each text column, 65,535 for `TEXT`), integer ranges, booleans (0 or 1),
NUL characters, timestamps and missing parent rows. It reports up to 20
problems as `<table>.<column> of row <primary key>: <problem>`, then
`… and <k> more`. Row values are omitted. Only the first eight hex characters
of a ledger key are shown.

ASM prepares the target schema separately. A failure can leave an empty
schema. The data transaction preserves IDs, account generations (including
NULL), session epochs, hashes, revocations and timestamps. ASM reads back and
compares every copied row before committing. PostgreSQL requires ownership
of the sequences to reset them.

If WAL files are inaccessible, ASM reports
`Cannot open <path> read-only (<reason>). Stop ASM and check file permissions.`

The following refusals exit with code 1 and leave target data unchanged.

| Condition                             | Message                                                                                                                                                   |
| ------------------------------------- | --------------------------------------------------------------------------------------------------------------------------------------------------------- |
| No target                             | `No target database: set DATABASE_URL or pass --to.`                                                                                                      |
| Target is SQLite                      | `The target must be a PostgreSQL or MySQL database.`                                                                                                      |
| Source is not a SQLite file           | `The source must be a SQLite database file.`                                                                                                              |
| Source file missing                   | `No SQLite database at <path>.`                                                                                                                           |
| Source not at this version's revision | `The source database is at revision <rev>; this ASM version needs c200a001. Start this ASM version once on the SQLite database, then run the copy again.` |
| Source never started on 2.0           | `The source database has no recorded configuration mode yet. Start this ASM version once on the SQLite database, then run the copy again.` |
| Key missing or wrong                  | `The configuration key is missing or does not match the source database, …` [Restore the key](configuration.md#if-the-key-is-lost) |
| Target has configuration              | `The target database already holds configuration. Pass --replace to delete it first.` |
| Preflight failed                      | `Cannot copy:` followed by the preflight lines                                                                                                            |
| Target has rows and no `--replace`    | `The target database already has data (users <n>, api_tokens <m>). Pass --replace to delete it first.`                                                    |
| Verification failed                   | `Copy verification failed for <table> (row <primary key>, column <name>). Nothing was changed.`                                                           |
| Target changed after the confirmation | `The target database changed since you confirmed (<table>: <n> rows, now <m>). Nothing was changed. Run the copy again.`                                  |
| Source changed during the copy        | `The SQLite database changed during the copy. Stop ASM and run asm db copy again.`                                                                        |
| Source read failed after preflight    | `Copy failed while reading the SQLite database (<exception class>). Nothing was changed.`                                                                 |
| A write or the sequence reset failed  | `Copy failed while writing <table> (rows <first id>–<last id>): <exception class><, SQLSTATE or error number>. Nothing was changed.`                      |

## Inspect or migrate the schema

```bash
docker compose exec app asm --version
docker compose exec app asm db status
```

`status` reads the configured database. A missing SQLite file or empty
database reports `not initialised` and exits 0 without creating anything.
A known older revision reports `behind: run asm db migrate` and also exits 0. At `c200a001` the output includes row counts for accounts, tokens, bans, SSO and connected apps.

To manage migrations separately, set `ASM_DB_MIGRATE_ON_START=false`.
Startup then requires the current revision and all tables on every engine.
To migrate, stop ASM and run the command with the same configuration. It ignores
the startup flag:

```bash
docker compose stop app &&
docker compose run --rm app asm db migrate &&
docker compose up -d
```

In a source checkout, prefix `asm` with `uv run`.
Exit codes are 0 for success, 1 for refusal or failure and 2 for usage errors.

### Downgrade the schema

```text
asm db downgrade --to <revision> [--config-file <file>] [--if-generation <n>] [--yes]
```

**To return to an older release, follow [Going back](#going-back)**: this command is
one of its steps. Once the database holds settings, it needs `--config-file`
with the file that `asm config prepare-rollback` wrote. It compares the file with
the current settings and refuses when they differ.

Run with ASM **stopped**: the migration lock stops a concurrent startup
migration, not a running server. `--to` accepts only older revisions that this
image knows; anything else is a usage error:

| Revision   | For releases   | What is dropped                                                                     |
| ---------- | -------------- | ----------------------------------------------------------------------------------- |
| `c180a001` | 1.8.x          | The table `app_config` with the stored settings. No accounts, tokens or connected apps are lost |
| `c131a001` | 1.3.1 to 1.7.x | Also `oauth_grants`: every connected MCP app is lost and its user connects it again |

Accounts, personal MCP tokens, grants and SSO identities stay in both cases.
The command prints what it dropped:

```text
Schema downgraded from c200a001 to c180a001.
Dropped: app_config.
```

A database already at the target
prints `Schema is already at <revision>.` and exits 0. Without a TTY and
without `--yes`, the command exits with code 2. A missing SQLite file is not
created: the command prints `The database is not initialised; there is nothing
to downgrade.` and exits 1.

MySQL commits each DDL statement on its own, so an interrupted migration can
stop halfway. An interrupted upgrade to `c200a001` is safe to run again with
`asm db migrate` or the next start. If a downgrade is interrupted, ASM reports
`A schema downgrade to <revision> was started and did not finish` and does not
start. Run the same downgrade command again, on any engine: it continues where
it stopped. **Do not start the older release before the command succeeds.**

An interrupted upgrade to `c180a001` is also safe to run again:
`asm db migrate` drops the unused, half-created `oauth_grants` and starts over.

One case on MySQL needs a manual step: a downgrade to `c131a001` of a database
that is already at `c180a001`. If it stops after dropping `oauth_grants` but
before updating the stamp, ASM reports that the table `oauth_grants` is missing
at `c180a001`. The table was the only change, so finish the downgrade by hand
with `UPDATE alembic_version SET version_num = 'c131a001';`, or restore your
backup. A downgrade that starts at `c200a001` never needs this.

If ASM reports that it cannot use the table `app_config`, the database holds a
table of that name that ASM did not create. ASM never changes or drops it: use
a separate database for ASM.

Server connections retry for up to 30 seconds. If two processes start on one
PostgreSQL or MySQL database, the second waits up to 60 seconds until the first has
finished the migration, then goes on or stops with an error. ASM refuses partial schemas, unknown revisions and missing
tables. For an interrupted first start, confirm the tables are empty and
belong to ASM before recreating the database. If any contain data, restore a
complete backup or select an empty database.

## Kubernetes

Mount a Secret named `asm-db` with a `url` key containing the connection
URL. Keep the `DATA_DIR` volume: it holds the
[configuration key](configuration.md#the-configuration-key). Use one replica and a
`Recreate` deployment strategy to avoid overlapping instances. Merge this fragment
into the pod spec. For the settings, see
[Configuration on Kubernetes](configuration.md#kubernetes).

```yaml
containers:
  - name: app
    env:
      - name: DATABASE_URL_FILE
        value: /run/secrets/asm-db/url
    volumeMounts:
      - name: asm-db
        mountPath: /run/secrets/asm-db
        readOnly: true
volumes:
  - name: asm-db
    secret:
      secretName: asm-db
```

## Backups

Wait for moves to finish and stop ASM for a consistent backup:

```bash
docker compose stop app &&
(umask 077; docker compose run --rm --no-deps -T app tar -C /app/data -cf - . > asm-data.tar) &&
tar -tf asm-data.tar
```

The last command lists what is in the copy of `DATA_DIR`. Start ASM again with
`docker compose up -d`, unless your next step needs it stopped. Save together:

- **`DATA_DIR`**: the SQLite database, `config.key` and `jwt_secret`.
- **With PostgreSQL or MySQL**: a dump with `pg_dump` or `mysqldump`, **and
  `config.key`** from `DATA_DIR`. The dump alone has no usable storage credentials.
- **Keys you pass yourself**: the content of `ASM_CONFIG_KEY_FILE` or
  `ASM_CONFIG_KEY`, `JWT_SECRET_KEY` and the `ASM_SSE_KEY_…` variables.
- **Before an upgrade from 1.x**: also `config.json`. If `S3_FILE_MANAGER_CONFIG` names a
  file outside `DATA_DIR`, copy that file too: it holds all roles and their credentials.
- **In [managed mode](configuration.md#managed-file)**: your configuration file, **and
  the value of every `${NAME}` in it**: the environment file or the Kubernetes Secret
  they come from. The file holds only the names, and ASM can't use it without the values.

For live SQLite backups use `sqlite3 .backup`. Copying a running database file alone
can miss committed WAL changes. A backup with its key is a credential: keep it as
safe as one. Back up objects separately at the provider.

### Restore a backup

**This replaces everything in `DATA_DIR`.** The old content is deleted first, so check that
the file is complete before you start:

```bash
tar -tf asm-data.tar
```

It must finish without an error. A 2.0 backup in database mode lists `config.key`, and with
SQLite also `another_s3_manager.db`. The image must be the version
the backup was made with, or a newer one, which upgrades the database at its start. Also put
back the keys and variables that were set then. Then, with SQLite:

```bash
docker compose stop app &&
docker compose run --rm --no-deps -T app sh -c \
  'umask 077; find /app/data -mindepth 1 -delete && tar -C /app/data -xf -' < asm-data.tar &&
docker compose up -d
```

- **With PostgreSQL or MySQL**, run the block without its last line. Load the dump from the
  **same** backup into an empty database with `psql` or `mysql`, then start ASM. The dump holds
  the settings, and `config.key` from `DATA_DIR` reads their credentials: one without the
  other gives roles with **Credentials unavailable**.
- **In managed mode, or with a 1.x backup**, also put the configuration file back if it was
  outside `DATA_DIR`. A 1.x backup and managed mode have no `config.key`.

A restore also brings back old passwords, tokens and grants. Check them before you let users
in.

## Going back

Run the commands with the image you are leaving, with ASM **stopped**, and with the
same volume and environment. The examples use the Compose service name `app`; with
an overlay, pass the same `-f` files. On Kubernetes, use the pod
[with ASM stopped](configuration.md#run-commands-with-asm-stopped).

### To 1.8.x

1.8.x refuses to start on the newer schema and reads its settings from
`config.json`. [Back up](#backups) first. Then write that file and downgrade:

```bash
docker compose stop app &&
docker compose run --rm --no-deps app asm config prepare-rollback \
  --to 1.8 --output /app/data/config.json &&
docker compose run --rm --no-deps app asm db downgrade \
  --to c180a001 --config-file /app/data/config.json
```

On Kubernetes, after [checking the current context and namespace](configuration.md#kubernetes):

```bash
kubectl exec -it deploy/asm -- asm config prepare-rollback \
  --to 1.8 --output /app/data/config.json &&
kubectl exec -it deploy/asm -- asm db downgrade \
  --to c180a001 --config-file /app/data/config.json
```

It worked if you see `Schema downgraded from c200a001 to c180a001.` From then on **the file
is the only copy of your current settings**, because the downgrade removes them from the
database. Keep it, also if you change your mind: 2.0 imports it again when
`S3_FILE_MANAGER_CONFIG` names it.

Otherwise don't start 1.8.x: see the messages below. Delete the file only if the downgrade
was refused or never ran and you stay on 2.0. It holds all credentials in plain text. Keep
it if the message says `Configuration downgrade is incomplete.`

Before you start 1.8.x:

1. **Set both lines that `prepare-rollback` printed** after
   `Start ASM 1.8 with these settings:`, exactly as they are: `S3_FILE_MANAGER_CONFIG=…`
   and `DATA_DIR=…`. Put them under `environment` in the Compose file, or under `env` in
   the Deployment. Without `DATA_DIR`, 1.8 looks for its database beside the file.
2. **Keep private addresses closed.** If `prepare-rollback` printed a warning that ends
   with `start it with ASM_ALLOWED_STORAGE_ORIGINS=…`, set exactly that. For 1.8.x an
   unset variable means that private addresses are allowed. Without the warning they
   were allowed before too.
3. Change the image tag to the 1.8 release.
4. Run `docker compose up -d`. On Kubernetes, restore the command and the probes and
   apply the Deployment. Then open a bucket of every role.

Accounts, tokens and connected MCP apps stay. 1.8 needs the credentials in the file in
plain text. Upgrading again imports it like the first time.

- `The output file already exists.` In [managed mode](configuration.md#managed-file),
  or when an old `config.json` is mounted, write another file, for example
  `/app/data/config-1.8.json`, and pass the same file to the downgrade. In managed mode 1.8 can also go on with
  your own file if it has no `schema_version` and no `${NAME}`: then keep your
  `S3_FILE_MANAGER_CONFIG`, set the printed `DATA_DIR`, and delete the file you wrote
  once 1.8 works.
- `ASM 1.8 cannot represent No buckets.` For 1.8 an empty list means every bucket.
  Remove the listed roles or give them buckets, then run the command again.
- `Rollback requires every SSE-C role to have a valid approval.`
  [Approve](encryption.md#approve-an-sse-c-role) or remove the listed roles.
- `These roles can't be used.` Repair or remove them. If the key is lost,
  [recover](configuration.md#if-the-key-is-lost) first.
- `The selected file does not match the current ASM 1.8 configuration export.` The
  settings changed after you wrote the file. Write a new one.
- `Configuration downgrade is incomplete.` Keep ASM stopped and run the same
  downgrade command with the same file again.

### After a failed first start

ASM checks the file, the key and the data directory before it changes the database, so
after most failures 1.8 still starts. A later failure may have upgraded the schema, and
even have recorded the settings. Then the message ends with the commands that go back:
only the downgrade while no settings are recorded, otherwise `prepare-rollback` and the
downgrade with `--config-file`, and the `S3_FILE_MANAGER_CONFIG` and `DATA_DIR` lines to
set for 1.8. Run them with the 2.0 image and ASM stopped.

Once the first start is complete, a refusal names only its reason. If you no longer have
the message, ask the database:

```bash
docker compose stop app
docker compose run --rm --no-deps app asm db status
docker compose run --rm --no-deps app asm config status
```

| `asm db status` shows                                         | `asm config status` shows               | What to do                                                                                                                                 |
| ------------------------------------------------------------- | --------------------------------------- | ------------------------------------------------------------------------------------------------------------------------------------------ |
| `c180a001 (behind: run asm db migrate)`, or an older revision | a refusal, because the schema is behind | The database was not upgraded. Start the old image.                                                                                        |
| `c200a001 (up to date)`                                       | `mode: uninitialized`                   | No settings were stored. Run `asm db downgrade --to c180a001 --yes` **without** `--config-file`, then start 1.8.x with your `config.json`. |
| `c200a001 (up to date)`                                       | `mode: database` or `mode: managed`     | The settings are recorded. Follow [To 1.8.x](#to-18x) with `prepare-rollback` and `--config-file`.                                         |
| a message that a schema step did not finish                   | the same                                | Run the command that the message names, then look again.                                                                                   |

If you leave out `--config-file` although settings are recorded, the downgrade changes
nothing and says `The database holds configuration, which the older release cannot read.`

`config.json` may be renamed already, or still be there. If it is there,
`prepare-rollback` says `The output file already exists.`: write another file as
described above.

### To 1.7.x

The same steps with `--to c131a001` in the downgrade, then start 1.7.x.

**Rolling back re-enables every personal token**, because 1.7.x does not enforce
`mcp_oauth.personal_tokens`. The downgrade drops every connected MCP app; after
upgrading again, people connect them again. For 1.6, also
[change the file](sso.md#rolling-back-to-16).

### From a server database to SQLite

There is no copy from PostgreSQL or MySQL to SQLite. A fresh server installation
has no SQLite file to return to.

- **Before serving users on the server database.** Stop ASM, remove the overlay and
  unset both `DATABASE_URL_FILE` and `DATABASE_URL`. Start with the original SQLite
  file and the same `DATA_DIR`. It still holds exactly what you copied.
- **After serving users on the server database.** Treat this as restoring an old
  backup. You lose **every change** made on the server, settings included. Stop
  ASM, remove the overlay and both URL settings, and start with the old file
  **closed to users**. Remove the published port or bind it to loopback only and
  stop the reverse proxy. Old passwords, revoked MCP tokens, enabled accounts,
  previous grants and removed roles can work immediately. Revoke tokens, reset
  passwords, disable users and correct grants before reopening access.
