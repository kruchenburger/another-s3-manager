"""Console adapter: database administration (`asm db`) and configuration (`asm config`).

Parses, asks and prints. Every rule lives behind it, in `schema`, `database_copy` and
`configuration.Console`.
"""

import argparse
import http.client
import json
import shlex
import sys
import time
from pathlib import Path

from another_s3_manager import config, configuration, constants, database, database_copy, schema


class _Parser(argparse.ArgumentParser):
    def error(self, message):
        # argparse echoes stray arguments, which may include a connection URL or a credential.
        if "://" in message:
            message = "invalid database arguments"
        elif message.startswith("unrecognized arguments"):
            message = "unrecognized arguments"
        super().error(message)


def _ask(question: str) -> bool:
    try:
        return input(question).strip().lower() in {"y", "yes"}
    except (EOFError, KeyboardInterrupt):
        return False


# --- asm db ----------------------------------------------------------------------------------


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


def _confirm_copy(path, target, counts, previous, configured) -> bool:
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
    if configured is not None:
        print(f"The stored configuration of the target is deleted too: {configured}.")
    return _ask(f"Copy {summary} from {path}\ninto {target.replace('://', ' at ', 1)}? [y/N] ")


def _confirm_downgrade(status: schema.DatabaseStatus, target: str) -> bool:
    print(f"database:  {status.target}")
    return _ask(
        f"Downgrade the schema from {status.revision} to {target}? "
        "Tables added after it are dropped with their rows. [y/N] "
    )


def _print_downgrade(result: schema.Downgrade | None, target: str) -> None:
    if result is None:
        print(f"Schema is already at {target}.")
        return
    print(f"Schema downgraded from {result.previous} to {result.target}.")
    print("Dropped: " + (", ".join(result.dropped) if result.dropped else "nothing") + ".")


def _export_check(args):
    """The proof a downgrade needs before it drops stored configuration."""
    if args.config_file is None:
        return None

    def check(query) -> None:
        try:
            config.console().require_rollback_export(query, args.config_file, expected_generation=args.if_generation)
        except _CONFIG_ERRORS as error:
            raise schema.DatabaseStartupError(_config_problem(error)) from None

    return check


def _downgrade(args, parser) -> int:
    if args.target not in schema.downgrade_targets():
        parser.error(f"--to must be one of: {', '.join(schema.downgrade_targets())}")
    if args.if_generation is not None and args.config_file is None:
        parser.error("--if-generation needs --config-file")
    if not args.yes:
        _require_tty(args, parser)
        status = schema.database_status(allow_unfinished=True)
        if status.revision not in (None, args.target) and not _confirm_downgrade(status, args.target):
            print("Downgrade cancelled.", file=sys.stderr)
            return 1
    _print_downgrade(schema.downgrade_schema(args.target, check_export=_export_check(args)), args.target)
    return 0


def _copy(args, parser) -> int:
    _require_tty(args, parser)
    counts = database_copy.copy_database(
        args.source,
        args.to,
        args.replace,
        None if args.yes else _confirm_copy,
        warn=lambda message: print(f"Warning: {message}", file=sys.stderr),
    )
    print(f"Copied and verified: {_counts(counts)}.")
    print("Connected MCP apps are not copied; users connect them again.")
    print("The SQLite file was not changed. Start ASM with DATABASE_URL set to use the new database.")
    return 0


def _db_status(args, parser) -> int:
    _print_status(schema.database_status())
    return 0


def _migrate(args, parser) -> int:
    _print_migration(schema.ensure_schema(explicit=True))
    return 0


# --- asm config ------------------------------------------------------------------------------

_CONFIG_ERRORS = (configuration.ConfigInvalid, configuration.ConfigUpdateError, configuration.DocumentError)


def _config_problem(error: Exception) -> str:
    if isinstance(error, configuration.OperatorRefusal):
        return error.reason
    if isinstance(error, configuration.ConfigUnavailable):
        return f"The configuration is not usable: {error}."
    return f"Configuration refused: {str(error).rstrip('.')}."


def _require_tty(args, parser) -> None:
    """Before anything is read or shown: a run nobody can confirm is a wrong command (exit 2)."""
    if not args.yes and not sys.stdin.isatty():
        parser.error("confirmation requires a TTY or --yes")


def _confirmed(args, prompt: str) -> bool:
    if args.yes or _ask(prompt + " "):
        return True
    print("Operation cancelled.", file=sys.stderr)
    return False


def _warn(messages) -> None:
    for message in messages:
        print(f"Warning: {message}", file=sys.stderr)


def _fields(fields) -> str:
    return ", ".join(f"{role}.{name}" for role, name in fields) or "none"


def _console() -> configuration.Console:
    _require_schema()
    return config.console()


def _require_schema() -> None:
    """Configuration commands never create or upgrade a database."""
    status = schema.database_status()
    if status.revision is None:
        raise schema.DatabaseStartupError("The database is not initialised. Start ASM, or run asm db migrate.")
    schema.require_current(status)


# `status --wait`. The server listens only once its start is over, so /health answering is the proof.
_WAIT_SECONDS = 300
_WAIT_POLL_SECONDS = 2
_WAIT_REQUEST_SECONDS = 5
_WAIT_TIMED_OUT = 3


def _answers(host: str, port: int, timeout: float) -> bool:
    """GET /health, directly: http.client takes no proxy from the environment and follows no redirect."""
    connection = http.client.HTTPConnection(host, port, timeout=timeout)
    try:
        connection.request("GET", "/health")
        return connection.getresponse().status == 200
    except (OSError, http.client.HTTPException):
        return False
    finally:
        connection.close()


def _wait_for_server(seconds: int) -> bool:
    """Ask until ASM answers or the time is over. Reads no database."""
    host, port = constants.local_server_address()
    deadline = time.monotonic() + seconds
    announced = False
    while (left := deadline - time.monotonic()) > 0:
        if _answers(host, port, min(_WAIT_REQUEST_SECONDS, left)):
            return True
        if not announced:
            print("Waiting for ASM to finish starting.", file=sys.stderr)
            announced = True
        time.sleep(max(0, min(_WAIT_POLL_SECONDS, deadline - time.monotonic())))
    print(
        f"ASM did not answer within {seconds} s (GET /health on {host}, port {port}). Check its log. --wait asks "
        "the ASM of its own container: run this command in the container where ASM runs.",
        file=sys.stderr,
    )
    return False


def _print_review(review: configuration.Review) -> None:
    print(f"Roles added:      {', '.join(review.added) or 'none'}")
    print(f"Roles removed:    {', '.join(review.removed) or 'none'}")
    print(f"Roles changed:    {', '.join(review.changed) or 'none'}")
    for role, (grants, defaults) in review.access.items():
        print(f"Access removed:   {role}: {grants} grants, {defaults} default roles")
    print(f"Settings changed: {', '.join(review.settings) or 'none'}")
    for path in review.operator_settings:
        print(f"Operator setting: {path}")
    for role, name, action in review.secrets:
        print(f"Secret:           {role}.{name} {action}")
    for role, endpoint in review.unapproved:
        command = f"asm config approve-sse {shlex.quote(role)} --endpoint {shlex.quote(endpoint)}"
        print(f"Not approved:     {role}. To use it: {command}")
    print(f"Storage endpoint policy: {review.endpoint_policy}")
    _warn(review.warnings)


def _print_stored(publication: configuration.Publication) -> None:
    if publication.changed:
        print(f"Stored configuration generation {publication.generation}.")
    else:
        print(f"Nothing to change. The configuration stays at generation {publication.generation}.")


def _config_status(args, parser) -> int:
    if args.wait is not None:
        try:
            if not _wait_for_server(args.wait):
                return _WAIT_TIMED_OUT
        except KeyboardInterrupt:
            print("Stopped waiting. ASM was not touched.", file=sys.stderr)
            return 130
    status = _console().status()
    if args.json:
        print(json.dumps(status, indent=2))
        return 0
    key, policy = status["key"], status["endpoint_policy"]
    print(f"mode:             {status['mode']}")
    print(f"generation:       {status['generation']}")
    print(f"key:              {key['state']}" + (f" ({key['source']})" if key["source"] else ""))
    print(f"endpoint policy:  {policy['effective']} ({policy['source']})")
    if policy["allowed_origins"]:
        print(f"allowed origins:  {', '.join(policy['allowed_origins'])}")
    print(f"upgrade access to private endpoints: {policy['retained_compatibility']}")
    for role in status["sse_roles"]:
        trusted = {None: "trusted by the managed file", True: "approved", False: "not approved"}[role["approved"]]
        print(f"SSE-C role:       {role['role']} ({trusted})")
        print(f"                  endpoint {role['endpoint']}")
    for role in status["unavailable_roles"]:
        print(f"unavailable role: {role['role'] or 'without a name'}: {role['reason']} ({role['code']})")
    _warn(status["warnings"])
    return 0


def _validate(args, parser) -> int:
    ready = schema.database_status().revision == database.SCHEMA_HEAD
    console = config.console()
    if args.managed:
        _warn(console.validate_managed(args.source, legacy=args.legacy))
    else:
        _print_review(console.validate(args.source, legacy=args.legacy, compare=ready))
    print("The configuration file is valid.")
    return 0


def _export(args, parser) -> int:
    if args.resolve_references and not args.include_secrets:
        parser.error("--resolve-references needs --include-secrets")
    if args.include_secrets:
        _require_tty(args, parser)
    configuration.refuse_existing_output(args.output)
    export = _console().export(include_secrets=args.include_secrets, resolve_references=args.resolve_references)
    _warn(export.warnings)
    if args.include_secrets:
        _print_exported(export)
        if not _confirmed(args, "Write the listed credentials in plaintext to the selected file? [y/N]"):
            return 1
    return _write_export(args.output, export)


def _print_exported(export: configuration.Export) -> None:
    print(f"Credentials: {_fields(export.secrets)}")
    if export.resolved:
        print(f"Resolved from the environment: {_fields(export.resolved)}")
        _warn(["This export includes credentials resolved from the environment."])


def _write_export(path: Path, export: configuration.Export) -> int:
    configuration.write_output(path, export.text)
    print(f"Wrote {path}.")
    print(f"Source generation: {export.generation}", file=sys.stderr)
    return 0


def _apply(args, parser) -> int:
    if args.if_generation is None and not args.force:
        parser.error("Use --if-generation with the inspected generation, or --force for an unconditional apply.")
    _require_tty(args, parser)
    console = _console()
    proposal = console.propose_apply(
        args.source,
        legacy=args.legacy,
        expected_generation=args.if_generation,
        strict_endpoints=args.endpoint_default == "strict",
    )
    _print_review(proposal.review)
    if args.force:
        print(f"Unconditional apply (--force). The stored generation is {proposal.review.generation}.")
    else:
        print(f"Expected generation: {proposal.expected_generation}")
    if not _confirmed(args, "Apply this configuration and the listed access changes? [y/N]"):
        return 1
    _print_stored(console.commit(proposal))
    return 0


def _set(args, parser) -> int:
    if args.path not in configuration.settable_paths():
        parser.error(f"PATH must be one of: {', '.join(configuration.settable_paths())}")
    if args.value == "-" and not args.yes:
        parser.error("--value-json - requires --yes")
    _require_tty(args, parser)
    console = _console()
    value = sys.stdin.buffer.read(configuration.MAX_INTERCHANGE_BYTES + 1) if args.value == "-" else Path(args.value)
    proposal = console.propose_set(args.path, value, expected_generation=args.if_generation)
    for path in proposal.review.operator_settings:
        print(f"Operator setting: {path}")
    print(f"Expected generation: {proposal.expected_generation}")
    if not _confirmed(args, "Apply this setting change? [y/N]"):
        return 1
    _print_stored(console.commit(proposal))
    return 0


def _approve(args, parser) -> int:
    _require_tty(args, parser)
    console = _console()
    proposal = console.propose_approval(args.role, args.endpoint, expected_generation=args.if_generation)
    for label, value in proposal.connection:
        print(f"{label}: {value}")
    print(f"Expected generation: {proposal.expected_generation}")
    variable = dict(proposal.connection)["variable"]
    if not _confirmed(args, f"Send the key in {variable} to this endpoint on every request? [y/N]"):
        return 1
    _print_stored(console.commit(proposal))
    return 0


def _switch_mode(args, parser) -> int:
    _require_tty(args, parser)
    console = _console()
    switch = console.plan_mode(args.mode, args.source)
    if switch is None:
        print(f"The configuration is already in {args.mode} mode.")
        return 0
    print(f"Source: {args.source}")
    print(f"Current generation: {switch.review.generation}")
    _print_review(switch.review)
    if not _confirmed(args, f"Switch configuration authority to {args.mode} with the listed changes? [y/N]"):
        return 1
    print(f"Switched to {args.mode} mode, generation {console.switch_mode(switch)}.")
    return 0


def _rekey(args, parser) -> int:
    _require_tty(args, parser)
    console = _console()
    work = console.plan_rekey()
    _print_key_work(work, "Invalid approvals, kept as they are")
    if not _confirmed(args, "Re-encrypt configuration with the first key in the configured key source? [y/N]"):
        return 1
    _print_stored(console.rekey(work))
    return 0


def _recover(args, parser) -> int:
    _require_tty(args, parser)
    console = _console()
    work = console.plan_recovery()
    _print_key_work(work, "SSE-C approvals to remove")
    if work.endpoint_exception:
        print("The upgrade access to private storage endpoints is removed.")
    if not _confirmed(
        args,
        "Start using the new key? The listed credentials stay unavailable until re-entered, and all SSE-C "
        "approvals are removed. [y/N]",
    ):
        return 1
    _print_stored(console.recover(work))
    return 0


def _print_key_work(work: configuration.KeyWork, approvals: str) -> None:
    print(f"Current generation: {work.generation}")
    print(f"Unreadable credentials: {_fields(work.unreadable)}")
    print(f"{approvals}: {', '.join(work.approvals) or 'none'}")
    _warn(work.warnings)


def _prepare_rollback(args, parser) -> int:
    _require_tty(args, parser)
    configuration.refuse_existing_output(args.output)
    export = _console().rollback_export()
    _warn(export.warnings)
    _print_exported(export)
    if not _confirmed(args, "Write a plaintext configuration for ASM 1.8? [y/N]"):
        return 1
    _write_export(args.output, export)
    # 1.8 would look for its database beside the new file.
    data_dir = constants.data_dir_line(constants.resolve_data_dir())
    print(
        f"Start ASM 1.8 with these settings:\nS3_FILE_MANAGER_CONFIG={args.output.absolute()}\n{data_dir}",
        file=sys.stderr,
    )
    return 0


# --- Grammar ---------------------------------------------------------------------------------


def _generation(text: str) -> int:
    if not (text.isascii() and text.isdigit() and len(text) <= 19):
        raise argparse.ArgumentTypeError("expected a generation number")
    return int(text)


def _seconds(text: str) -> int:
    if not (text.isascii() and text.isdigit() and len(text) <= 6 and int(text)):
        raise argparse.ArgumentTypeError("expected a number of seconds, at least 1")
    return int(text)


def _add(commands, name: str, run, text: str) -> argparse.ArgumentParser:
    command = commands.add_parser(name, help=text, description=text, allow_abbrev=False)
    command.set_defaults(run=run, parser=command)
    return command


def _add_yes(command: argparse.ArgumentParser) -> None:
    command.add_argument("--yes", action="store_true", help="Skip confirmation. Required without a TTY.")


def _add_generation(command) -> None:
    command.add_argument(
        "--if-generation", type=_generation, metavar="N", help="Refuse unless this generation is stored."
    )


def _add_source(command: argparse.ArgumentParser) -> None:
    command.add_argument("--from", dest="source", type=Path, metavar="FILE", required=True, help="File to read.")


def _add_output(command: argparse.ArgumentParser) -> None:
    command.add_argument("--output", type=Path, metavar="FILE", required=True, help="New file to write.")


def _add_db_commands(commands) -> None:
    _add(commands, "status", _db_status, "Show the database and schema without writing.")
    _add(commands, "migrate", _migrate, "Create or upgrade the schema. Stop ASM first.")
    copy = _add(commands, "copy", _copy, "Copy SQLite data to PostgreSQL or MySQL. Stop ASM first.")
    copy.add_argument(
        "--from", dest="source", metavar="PATH", help="SQLite file (default: DATA_DIR/another_s3_manager.db)."
    )
    copy.add_argument("--to", metavar="URL", help="Target database (default: DATABASE_URL_FILE or DATABASE_URL).")
    copy.add_argument("--replace", action="store_true", help="Delete existing target data in the copy transaction.")
    _add_yes(copy)
    downgrade = _add(
        commands, "downgrade", _downgrade, "Downgrade the schema for an older ASM release. Stop ASM first."
    )
    downgrade.add_argument("--to", dest="target", metavar="REVISION", required=True, help="Target revision.")
    downgrade.add_argument(
        "--config-file",
        type=Path,
        metavar="FILE",
        help="Current output of asm config prepare-rollback. Required when the database holds the configuration.",
    )
    _add_generation(downgrade)
    _add_yes(downgrade)


def _add_config_commands(commands) -> None:
    status = _add(commands, "status", _config_status, "Show the configuration mode, key and roles without writing.")
    status.add_argument("--json", action="store_true", help="Print JSON.")
    status.add_argument(
        "--wait",
        type=_seconds,
        nargs="?",
        const=_WAIT_SECONDS,
        metavar="SECONDS",
        help=f"First wait until ASM in this container answers GET /health, which it does once it has started "
        f"(at most {_WAIT_SECONDS} s by default). Exit code {_WAIT_TIMED_OUT} on timeout.",
    )

    validate = _add(commands, "validate", _validate, "Check a configuration file without changing anything.")
    _add_source(validate)
    validate.add_argument("--legacy", action="store_true", help="The file is an ASM 1.x config.json.")
    validate.add_argument("--managed", action="store_true", help="Check the file as the source of managed mode.")

    export = _add(commands, "export", _export, "Write the current configuration to a new file.")
    _add_output(export)
    export.add_argument("--include-secrets", action="store_true", help="Write credentials in plain text.")
    export.add_argument(
        "--resolve-references", action="store_true", help="Replace environment references with their values."
    )
    _add_yes(export)

    apply = _add(commands, "apply", _apply, "Replace the whole configuration with a file.")
    _add_source(apply)
    apply.add_argument("--legacy", action="store_true", help="The file is an ASM 1.x config.json.")
    condition = apply.add_mutually_exclusive_group()
    _add_generation(condition)
    condition.add_argument("--force", action="store_true", help="Apply over any stored generation.")
    apply.add_argument(
        "--endpoint-default", choices=["strict"], help="Stop allowing private storage endpoints kept by an upgrade."
    )
    _add_yes(apply)

    set_command = _add(commands, "set", _set, "Change one setting that only the operator may change.")
    set_command.add_argument("path", metavar="PATH", help="/mcp_oauth, one of its settings, or email linking.")
    set_command.add_argument(
        "--value-json", dest="value", metavar="FILE|-", required=True, help="File with the JSON value, or - for stdin."
    )
    _add_generation(set_command)
    _add_yes(set_command)

    approve = _add(commands, "approve-sse", _approve, "Allow a role to send its SSE-C key to its endpoint.")
    approve.add_argument("role", metavar="ROLE")
    approve.add_argument("--endpoint", metavar="URL|aws", required=True, help="The exact endpoint of the role.")
    _add_generation(approve)
    _add_yes(approve)

    switch = _add(commands, "switch-mode", _switch_mode, "Change where the configuration lives. Stop ASM first.")
    switch.add_argument("mode", choices=["database", "managed"])
    _add_source(switch)
    _add_yes(switch)

    _add_yes(_add(commands, "rekey", _rekey, "Encrypt stored credentials with the newest key. Stop ASM first."))
    _add_yes(_add(commands, "recover", _recover, "Start over after the key was lost. Stop ASM first."))

    rollback = _add(
        commands, "prepare-rollback", _prepare_rollback, "Write the configuration for an older release. Stop ASM first."
    )
    rollback.add_argument("--to", choices=["1.8"], required=True, help="The release to go back to.")
    _add_output(rollback)
    _add_yes(rollback)


def _arguments() -> _Parser:
    parser = _Parser(prog="asm", allow_abbrev=False)
    parser.add_argument("--version", action="version", version=f"asm {constants.APP_VERSION}")
    areas = parser.add_subparsers(dest="area", required=True)
    db = areas.add_parser("db", help="Inspect, migrate, downgrade or copy the ASM database.", allow_abbrev=False)
    _add_db_commands(db.add_subparsers(dest="action", required=True))
    settings = areas.add_parser("config", help="Inspect and change the ASM configuration.", allow_abbrev=False)
    _add_config_commands(settings.add_subparsers(dest="action", required=True))
    return parser


def main(argv: list[str] | None = None) -> int:
    args = _arguments().parse_args(argv)
    try:
        constants.resolve_data_dir()
        return args.run(args, args.parser)
    except constants.LocationError as error:
        print(error, file=sys.stderr)
    except schema.DatabaseStartupError as error:
        print(error.cli_message, file=sys.stderr)
    except _CONFIG_ERRORS as error:
        print(_config_problem(error), file=sys.stderr)
    except (database_copy.CopyError, database.DatabaseError) as error:
        print(error, file=sys.stderr)
    return 1
