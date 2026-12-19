"""Edit an `asm config export` for the CI rollback check (ci.yml, build-check job).

Piped into the current image on stdin, like rollback-fixture.py; never copied into it:

    python - SOURCE OUTPUT [closed] [customer-key]

writes SOURCE with one setting and one credential changed (ROLLBACK_SECRET). `closed` adds a role
without buckets and `customer-key` an SSE-C role: ASM 1.8 must get neither without the operator.
"""

import json
import os
import sys
from pathlib import Path

ROLE = "rollback-s3"


def s3_role(name, **fields):
    return {
        "name": name,
        "type": "s3_compatible",
        "endpoint_url": "https://s3.rollback.test",
        "access_key_id": "rollback",
        "secret_access_key": os.environ["ROLLBACK_SECRET"],
        "allowed_buckets": ["rollback-files"],
        **fields,
    }


def main(source, output, *extra):
    settings = json.loads(Path(source).read_text(encoding="utf-8"))
    settings["max_file_size"] = 12345678
    roles = [role for role in settings["roles"] if not role["name"].startswith("rollback-")]
    roles.append(s3_role(ROLE))
    if "closed" in extra:
        roles.append({"name": "rollback-closed", "type": "default", "allowed_buckets": []})
    if "customer-key" in extra:
        roles.append(
            s3_role("rollback-customer-key", sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_ROLLBACK_CUSTOMER_KEY")
        )
    Path(output).write_text(json.dumps({**settings, "roles": roles}), encoding="utf-8")


if __name__ == "__main__":
    main(*sys.argv[1:])
