"""Stored configuration for the CI rollback check (ci.yml, build-check job), with ASM stopped.

Piped into the current image on stdin, like rollback-fixture.py; never copied into it:

    python - store                     put config.json into the database, as database mode keeps it
    python - edit SOURCE OUTPUT [closed]
                                       write SOURCE with one setting and one credential changed
                                       (ROLLBACK_SECRET), and with a role without buckets if asked

Everything else the job does with the stored configuration goes through the real `asm config`
and `asm db` commands. `store` writes the rows itself because no command starts database mode yet.
"""

import json
import os
import sys
from dataclasses import replace
from pathlib import Path

from sqlalchemy import select

from another_s3_manager import control_record
from another_s3_manager.configuration import document
from another_s3_manager.constants import CONFIG_FILE
from another_s3_manager.database import begin_write, session_scope
from another_s3_manager.models import AppConfig

ROLE = "rollback-s3"


def store():
    settings = document.parse_interchange(CONFIG_FILE.read_bytes()).config
    with session_scope() as session:
        begin_write(session)
        control = session.scalar(select(AppConfig).where(AppConfig.id == 0))
        control.control = replace(control_record.parse(control.control), mode="database").dump()
        control.generation = 1
        session.add(
            AppConfig(
                id=1,
                generation=1,
                schema_version=document.SCHEMA_VERSION,
                document=document.dump_stored(document.StoredDocument(settings)),
                updated_by="bootstrap",
            )
        )


def edit(source, output, closed):
    settings = json.loads(Path(source).read_text(encoding="utf-8"))
    settings["max_file_size"] = 12345678
    roles = [role for role in settings["roles"] if role["name"] not in (ROLE, "rollback-closed")]
    roles.append(
        {
            "name": ROLE,
            "type": "s3_compatible",
            "endpoint_url": "https://s3.rollback.test",
            "access_key_id": "rollback",
            "secret_access_key": os.environ["ROLLBACK_SECRET"],
            "allowed_buckets": ["rollback-files"],
        }
    )
    if closed:
        roles.append({"name": "rollback-closed", "type": "default", "allowed_buckets": []})
    Path(output).write_text(json.dumps({**settings, "roles": roles}), encoding="utf-8")


if __name__ == "__main__":
    if sys.argv[1] == "store":
        store()
    else:
        edit(sys.argv[2], sys.argv[3], "closed" in sys.argv[4:])
