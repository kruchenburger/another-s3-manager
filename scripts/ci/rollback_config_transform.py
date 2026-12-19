"""Make the prepared config.json acceptable to ASM 1.6: python3 this.py path/to/config.json"""

import json
import os
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as f:
    config = json.load(f)
oidc = config.get("auth", {}).get("oidc", {})
# 3. 1.6 refuses email_linking whatever its value.
oidc.pop("email_linking", None)
mapping = oidc.get("role_mapping", {})
if "rules" in mapping:
    kept = []
    for rule in mapping["rules"]:
        admit = rule.pop("admit", False)
        # 1. An admit-only rule has no 1.6 equivalent: delete it.
        if admit and not rule.get("admin") and not rule.get("roles"):
            continue
        # 2. A mixed rule keeps its roles and admin, without admit.
        kept.append(rule)
    mapping["rules"] = kept
temporary = path + ".tmp"
with open(temporary, "w", encoding="utf-8") as f:
    json.dump(config, f, indent=2, ensure_ascii=False)
os.replace(temporary, path)
