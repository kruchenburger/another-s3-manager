"""Console adapter for ASM database administration."""

import argparse
import sys

from another_s3_manager import constants, database, schema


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


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="asm", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"asm {constants.APP_VERSION}")
    db = parser.add_subparsers(required=True).add_parser("db", help="Inspect or migrate the ASM database.")
    commands = db.add_subparsers(dest="action", required=True)
    commands.add_parser("status", help="Show the database and schema without writing.")
    commands.add_parser("migrate", help="Create or upgrade the schema. Stop ASM first.")
    args = parser.parse_args(argv)
    try:
        if args.action == "status":
            _print_status(schema.database_status())
        else:
            _print_migration(schema.ensure_schema(explicit=True))
    except schema.DatabaseStartupError as error:
        print(error.cli_message, file=sys.stderr)
        return 1
    return 0
