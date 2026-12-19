---
title: "Use PostgreSQL or MySQL"
description: "Choose an ASM database, move users and tokens from SQLite, check the schema and recover an earlier installation."
---

# Use PostgreSQL or MySQL

Stay on **SQLite** if you have a persistent local volume and want one
container. Choose a server database if you already manage backups and access
there. The same ASM image includes both server drivers.

Run **one ASM instance** per database. [Move jobs](folders-and-move.md) live in
memory. Keep `DATA_DIR` on a persistent volume for `config.json` and the
generated `jwt_secret` even with a server database. Objects stay in S3.

## Upgrade from 1.8.x

The upgrade adds one internal table (schema `c200a001`) on every engine.
Your settings stay in `config.json`, and accounts, tokens and connected MCP
apps are untouched.

- **Default.** Change the image tag and restart. ASM upgrades the schema on
  start.
- **`ASM_DB_MIGRATE_ON_START=false`.** Stop ASM, run `asm db migrate` with the
  new image, then start it.

Back up the database first. 1.8.x refuses to start on the new schema: to
return to it, see [Going back](#going-back).

## Upgrade from 1.7.x

1.8.0 adds one table, `oauth_grants` (schema `c180a001`), for MCP apps that
users connect with SSO. It is the first upgrade that runs on PostgreSQL and
MySQL as well as SQLite.

- **Default.** Change the image tag and restart. On start ASM upgrades the
  schema under its migration lock and logs
  `Schema upgraded from c131a001 to c180a001.` Nothing else changes.
- **`ASM_DB_MIGRATE_ON_START=false`.** Startup refuses with
  `The database schema is not up to date ...`. Stop ASM, run
  `asm db migrate` with the 1.8.0 image, then start it.

To go back to 1.7.x, see [Going back](#going-back).

## Upgrade from 1.4.2

- **Keep SQLite.** Keep the same volume and change the published image tag to
  `1.5.0`. Run `docker compose pull && docker compose up -d` or update the
  Kubernetes image. The SQLite schema stays at `c131a001`. Read-only config
  mounts and s3manager environment roles still work. Review the
  [storage endpoint changes](endpoint-policy.md#upgrade-to-150).
- **Move an existing installation.** [Copy the data](#move-from-sqlite)
  before starting ASM on the server. Setting the URL alone selects a different
  database. It leaves the old SQLite file in place.
- **Legacy JSON files.** Only SQLite imports `users.json` and `bans.json`.
  Start ASM once on SQLite with both URL variables unset, then copy. A server
  installation warns and leaves the files alone. Accounts and bans are
  imported together or not at all. If a file cannot be read, ASM names it and
  does not start. Fix or delete that file and start again.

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

Wait for moves to finish and [back up ASM](#backups). Keep `DATA_DIR`,
`JWT_SECRET_KEY` (or `<DATA_DIR>/jwt_secret`), `COOKIE_SECURE` and the base
path unchanged so web sessions and MCP tokens keep working. Keep the same
`config.json` for role definitions.

Prepare the [Compose secrets](#set-up-compose). Use the same 1.5.0 image
for the copy and the subsequent start. The examples assume the published
image pinned to `1.5.0` in `docker-compose.yml`. With the repository's
source-based Compose file, check out the release and **replace `$C pull app`
with `$C build app`**. A local build may report `asm dev`. Check that the
copy command exists before stopping the old app.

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
stays unchanged.

If you started ASM on the server first, it may already contain an admin.
Stop ASM, inspect the target and back it up. Only if you intend to delete
all existing target data, repeat the copy step with
`$C run --rm app asm db copy --replace`. Check the six counts in the prompt
before confirming. Run `$C up -d` only after the copy succeeds.

### Copy options and refusals

```text
asm db copy [--from <sqlite path>] [--to <URL>] [--replace] [--yes]
```

Run with ASM stopped. The command copies users, grants, bans, tokens, SSO
identities and unexpired login-ledger rows from SQLite into a server database.
**Connected MCP apps are not copied**: users connect them again after the
move. `--replace` also deletes the target's connected apps.

- `--from` defaults to `<DATA_DIR>/another_s3_manager.db`. For a custom
  SQLite path, pass the path visible inside the container. The source must be
  at `c200a001`. ASM opens one read-only snapshot including committed WAL data
  and creates no files next to it. If anything commits to the source during the
  copy (ASM still running), the copy is rolled back.
- `--to` defaults to `DATABASE_URL_FILE` or `DATABASE_URL`. The Compose
  examples pass the URL through the mounted secret.
- **`--replace` deletes existing data in all six target tables.** The prompt
  shows the counts to be deleted. ASM rechecks them under the writer lock.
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
| Preflight failed                      | `Cannot copy:` followed by the preflight lines                                                                                                            |
| Target has rows and no `--replace`    | `The target database already has data (users <n>, api_tokens <m>). Pass --replace to delete it first.`                                                    |
| Verification failed                   | `Copy verification failed for <table> (row <primary key>, column <name>). Nothing was changed.`                                                           |
| Target changed after the confirmation | `The target database changed since you confirmed (<table>: <n> rows, now <m>). Nothing was changed. Run the copy again.`                                  |
| Source changed during the copy        | `The SQLite database changed during the copy. Stop ASM and run asm db copy again.`                                                                        |
| Source read failed after preflight    | `Copy failed while reading the SQLite database (<exception class>). Nothing was changed.`                                                                 |
| A write or the sequence reset failed  | `Copy failed while writing <table> (rows <first id>–<last id>): <exception class><, SQLSTATE or error number>. Nothing was changed.`                      |

## Inspect or migrate the schema

```bash
asm --version
asm db status
```

`status` reads the configured database. A missing SQLite file or empty
database reports `not initialised` and exits 0 without creating anything.
A known older revision reports `behind: run asm db migrate` and also exits 0. At `c200a001` the output includes row counts for accounts, tokens, bans, SSO and connected apps.

To manage migrations separately, set `ASM_DB_MIGRATE_ON_START=false`.
Startup then requires the current revision and all tables on every engine.
Stop ASM and run `asm db migrate` with the same configuration. It ignores
the startup flag. In a source checkout, prefix CLI commands with `uv run`.
Exit codes are 0 for success, 1 for refusal or failure and 2 for usage errors.

### Downgrade the schema

```text
asm db downgrade --to <revision> [--yes]
```

Run with ASM **stopped**: the migration lock stops a concurrent startup
migration, not a running server. `--to` accepts only older revisions that this
image knows; anything else is a usage error:

| Revision   | For releases   | What is dropped                                                                     |
| ---------- | -------------- | ----------------------------------------------------------------------------------- |
| `c180a001` | 1.8.x          | The internal table `app_config`. No accounts, tokens or connected apps are lost     |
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

Server connections retry for up to 30 seconds. The migration lock has a
60-second timeout. ASM refuses partial schemas, unknown revisions and missing
tables. For an interrupted first start, confirm the tables are empty and
belong to ASM before recreating the database. If any contain data, restore a
complete backup or select an empty database.

## Kubernetes

Mount a Secret named `asm-db` with a `url` key containing the connection
URL. Keep the existing `DATA_DIR` volume. Use one replica and a `Recreate`
deployment strategy to avoid overlapping instances. Merge this fragment into
the pod spec.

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

Wait for moves to finish and stop ASM for a consistent backup. Save
`DATA_DIR`, any separate `S3_FILE_MANAGER_CONFIG`, and the signing key
securely. Include a dump of the server database with `pg_dump` or
`mysqldump`. For live SQLite backups use `sqlite3 .backup`. Copying a
running database file alone can miss committed WAL changes. Protect the
backup like a credential and back up objects separately at the provider.

## Going back

1. **To 1.8.x, any engine.** 1.8.x refuses to start on the newer schema. Stop
   ASM, downgrade with the image you are leaving, then start 1.8.x on the same
   data:

   ```bash
   docker run --rm -v <data volume>:/app/data --entrypoint asm \
     ghcr.io/kruchenburger/another-s3-manager:<newer version> db downgrade --to c180a001 --yes
   ```

   With a server database, pass the same `DATABASE_URL_FILE` or
   `DATABASE_URL` as the app. Accounts, tokens and connected MCP apps stay.

2. **To 1.7.x, any engine.** 1.7.x refuses to start on a newer
   schema. Stop ASM, downgrade with the image you are leaving, then start
   1.7.x on the same data:

   ```bash
   docker run --rm -v <data volume>:/app/data --entrypoint asm \
     ghcr.io/kruchenburger/another-s3-manager:<newer version> db downgrade --to c131a001 --yes
   ```

   With a server database, pass the same `DATABASE_URL_FILE` or
   `DATABASE_URL` as the app. `config.json` needs no change: 1.7.x keeps
   `mcp_oauth` unread. **Rolling back re-enables every personal token**,
   because 1.7.x does not enforce `mcp_oauth.personal_tokens`. The downgrade
   drops every connected MCP app; after upgrading again, people connect them
   again.

3. **1.5.0 to 1.4.2 on the same SQLite database.** Change the image tag
   back to `1.4.2` and recreate the app with the same volume. The schema is
   unchanged and no data is lost.
4. **Before serving users on the server database.** Stop ASM, remove the
   overlay and unset both `DATABASE_URL_FILE` and `DATABASE_URL`. Start with
   the original SQLite file. It still holds exactly what you copied.
5. **After serving users on the server database.** Treat this as restoring
   an old backup. You lose **every change** made on the server. Stop ASM,
   remove the overlay and both URL settings, and start with the old file
   **closed to users**. Remove the published port or bind it to loopback
   only and stop the reverse proxy. Old passwords, revoked MCP tokens,
   enabled accounts and previous grants can work immediately. Revoke tokens,
   reset passwords, disable users and correct grants before reopening access.

ASM 1.5.0 has no server-to-SQLite copy. A fresh server installation has no
previous SQLite file to restore.
