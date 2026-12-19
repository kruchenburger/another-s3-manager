"""Console adapter for ASM database administration."""

import argparse
import sys

from another_s3_manager import constants, database, database_copy, schema


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse echoes stray arguments, which may include a connection URL.
        super().error("invalid database arguments" if "://" in message else message)


def _print_status(status: schema.DatabaseStatus) -> None:
    print(f"database:  {status.target}")
    if status.revision is None:
        print("schema:    not initialised")
    elif status.revision == database.SCHEMA_HEAD:
        print(f"schema:    {status.revision} (up to date)")
    else:
        print(f"schema:    {status.revision} (behind: run asm db migrate)")
    if status.counts:
        print("rows:      " + ", ".join(f"{name} {count}" for name, count in status.counts))


def _print_migration(previous: str | None) -> None:
    if previous is None:
        print(f"Schema created at {database.SCHEMA_HEAD}.")
    elif previous == database.SCHEMA_HEAD:
        print(f"Schema is up to date ({previous}).")
    else:
        print(f"Schema upgraded from {previous} to {database.SCHEMA_HEAD}.")


def _counts(counts: dict[str, int]) -> str:
    return ", ".join(f"{name} {count}" for name, count in counts.items())


def _confirm_copy(path, target, counts, previous) -> bool:
    nouns = [
        ("users", "user", "users"),
        ("user_roles", "role grant", "role grants"),
        ("api_tokens", "token", "tokens"),
        ("bans", "ban", "bans"),
        ("user_identities", "SSO identity", "SSO identities"),
    ]
    summary = ", ".join(f"{counts[key]} {one if counts[key] == 1 else many}" for key, one, many in nouns)
    if previous is not None:
        print(f"Now in the target, to be deleted: {_counts(previous)}.")
    try:
        return input(
            f"Copy {summary} from {path}\ninto {target.replace('://', ' at ', 1)}? [y/N] "
        ).strip().lower() in {"y", "yes"}
    except (EOFError, KeyboardInterrupt):
        return False


def _confirm_downgrade(status: schema.DatabaseStatus, target: str) -> bool:
    print(f"database:  {status.target}")
    try:
        return input(
            f"Downgrade the schema from {status.revision} to {target}? "
            "Tables added after it are dropped with their rows. [y/N] "
        ).strip().lower() in {"y", "yes"}
    except (EOFError, KeyboardInterrupt):
        return False


def _print_downgrade(result: schema.Downgrade | None, target: str) -> None:
    if result is None:
        print(f"Schema is already at {target}.")
        return
    print(f"Schema downgraded from {result.previous} to {result.target}.")
    print("Dropped: " + (", ".join(result.dropped) if result.dropped else "nothing") + ".")


def main(argv: list[str] | None = None) -> int:
    parser = _Parser(prog="asm", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"asm {constants.APP_VERSION}")
    db = parser.add_subparsers(required=True).add_parser(
        "db", help="Inspect, migrate, downgrade or copy the ASM database."
    )
    commands = db.add_subparsers(dest="action", required=True)
    commands.add_parser("status", help="Show the database and schema without writing.")
    commands.add_parser("migrate", help="Create or upgrade the schema. Stop ASM first.")
    copy = commands.add_parser(
        "copy",
        help="Copy SQLite data to PostgreSQL or MySQL. Stop ASM first.",
        description="Stop ASM before copying SQLite data to PostgreSQL or MySQL.",
        allow_abbrev=False,
    )
    copy.add_argument(
        "--from", dest="source", metavar="PATH", help="SQLite file (default: DATA_DIR/another_s3_manager.db)."
    )
    copy.add_argument("--to", metavar="URL", help="Target database (default: DATABASE_URL_FILE or DATABASE_URL).")
    copy.add_argument("--replace", action="store_true", help="Delete existing target data in the copy transaction.")
    copy.add_argument("--yes", action="store_true", help="Skip confirmation. Required without a TTY.")
    downgrade = commands.add_parser(
        "downgrade",
        help="Downgrade the schema for an older ASM release. Stop ASM first.",
        description="Stop ASM before downgrading the schema to the revision an older release needs.",
        allow_abbrev=False,
    )
    downgrade.add_argument("--to", dest="target", metavar="REVISION", required=True, help="Target revision.")
    downgrade.add_argument("--yes", action="store_true", help="Skip confirmation. Required without a TTY.")
    args = parser.parse_args(argv)
    try:
        if args.action == "downgrade":
            if args.target not in schema.downgrade_targets():
                downgrade.error(f"--to must be one of: {', '.join(schema.downgrade_targets())}")
            if not args.yes:
                if not sys.stdin.isatty():
                    downgrade.error("confirmation requires a TTY or --yes")
                status = schema.database_status(allow_unfinished=True)
                if status.revision not in (None, args.target) and not _confirm_downgrade(status, args.target):
                    print("Downgrade cancelled.", file=sys.stderr)
                    return 1
            _print_downgrade(schema.downgrade_schema(args.target), args.target)
        elif args.action == "status":
            _print_status(schema.database_status())
        elif args.action == "copy":
            if not args.yes and not sys.stdin.isatty():
                copy.error("confirmation requires a TTY or --yes")
            counts = database_copy.copy_database(
                args.source, args.to, args.replace, None if args.yes else _confirm_copy
            )
            print(f"Copied and verified: {_counts(counts)}.")
            print("Connected MCP apps are not copied; users connect them again.")
            print("The SQLite file was not changed. Start ASM with DATABASE_URL set to use the new database.")
        else:
            _print_migration(schema.ensure_schema(explicit=True))
    except schema.DatabaseStartupError as error:
        print(error.cli_message, file=sys.stderr)
        return 1
    except (database_copy.CopyError, database.DatabaseError) as error:
        print(error, file=sys.stderr)
        return 1
    return 0
