"""The configuration API while the settings are stored in the database (ASM-14, spec 10 and 12)."""

import json

import pytest

from another_s3_manager import access, config, configuration
from another_s3_manager.access import users
from tests.configuration.stored_config import DatabaseStore, FileStore, rows, write_rows
from tests.configuration.test_configuration_protection import KEY_1, KEY_2, PINNED, VAULT
from tests.test_web_user_lifecycle import authenticate

DEFAULT = {"name": "Default", "type": "default"}
CLOSED = {"name": "Closed", "type": "default", "allowed_buckets": []}
# Stored without its secret: it can't be used, and it must survive every unrelated save.
KEYED = {"name": "Keyed", "type": "credentials", "access_key_id": "AKIA" + "A" * 16}
SECRET = "example-only-secret"
VERSION_FIELDS = {"schema_version", "generation", "configuration"}
ROLE_MARKERS = {"available", "unavailable_code", "unavailable_reason", "sse_approved"}


@pytest.fixture
def api(app_client, monkeypatch):
    """Build the stored configuration and answer the client and an administrator's headers."""
    for name in ("ASM_CONFIG_KEY_FILE", "ASM_CONFIG_KEY", "ASM_ALLOWED_STORAGE_ORIGINS"):
        monkeypatch.delenv(name, raising=False)

    def build(*roles, key=None, pinned=False, store=DatabaseStore):
        if key is not None:
            monkeypatch.setenv("ASM_CONFIG_KEY", key)
        opened = store(monkeypatch, {"roles": list(roles) or [DEFAULT]})
        if pinned:
            write_rows(json.dumps(PINNED), generation=2)
        boss = users.create_user("boss", "hash", is_admin=True, must_change_password=False)
        return app_client, authenticate(app_client, boss), opened

    return build


def sent_back(body):
    """What the settings page sends for an unchanged page: no computed field and no marker."""
    computed = VERSION_FIELDS | {"auth_runtime", "current_role", "data_dir", "is_read_only"}
    roles = [
        {k: v for k, v in role.items() if k not in ROLE_MARKERS | {"sse_kms_key_id_set"}} for role in body["roles"]
    ]
    return {**{key: value for key, value in body.items() if key not in computed}, "schema_version": 2, "roles": roles}


def role_of(body, name):
    return next(role for role in body["roles"] if role["name"] == name)


def refusal(response):
    return response.status_code, response.json()["detail"]["code"]


# --- Reading ---


def test_an_administrator_reads_the_version_and_the_state(api):
    client, _, _ = api()
    response = client.get("/api/config")
    body = response.json()
    assert response.headers["etag"] == '"asm-config-1"' and response.headers["cache-control"] == "no-store"
    assert (body["schema_version"], body["generation"], body["is_read_only"]) == (2, "1", False)
    assert body["configuration"] == {
        "mode": "database",
        "endpoint_policy": "compatible",
        "key_state": "not-needed",
        "warnings": [],
    }
    assert role_of(body, "Default") == {**DEFAULT, "available": True, "sse_approved": False}


def test_config_json_answers_as_before(api):
    client, headers, _ = api(CLOSED, store=FileStore)
    response = client.get("/api/config")
    assert "etag" not in response.headers and not VERSION_FIELDS & response.json().keys()
    # An empty list in the file is every bucket, shown as such.
    assert response.json()["roles"] == [{**CLOSED, "allowed_buckets": None}]
    saved = client.post("/api/config", json={"roles": [DEFAULT]}, headers={**headers, "If-Match": "anything"})
    assert saved.status_code == 200 and saved.json().keys() == {"message", "removed_mapping_rules"}
    assert client.post("/api/config", content=b"{", headers=headers).status_code == 422


def test_an_unusable_role_is_shown_to_administrators_as_stored_and_to_others_as_a_name(api):
    client, _, _ = api(DEFAULT, KEYED)
    role = role_of(client.get("/api/config").json(), "Keyed")
    assert (role["type"], role["access_key_id"]) == ("credentials", KEYED["access_key_id"])
    assert (role["available"], role["unavailable_code"]) == (False, "ROLE_CONFIGURATION_INVALID")
    assert role["unavailable_reason"]

    member = users.create_user("member", "hash", allowed_roles=["Keyed"], must_change_password=False)
    authenticate(client, member)
    body = client.get("/api/config").json()
    assert "configuration" not in body and body["schema_version"] == 2
    assert body["roles"] == [
        {
            "name": "Keyed",
            "type": "unavailable",
            "allowed_buckets": None,
            "available": False,
            "unavailable_code": "ROLE_CONFIGURATION_INVALID",
        }
    ]


@pytest.mark.parametrize(
    "key,state,vault",
    [(KEY_1, "available", (True, None)), (KEY_2, "mismatch", (False, "ROLE_CREDENTIAL_UNAVAILABLE"))],
)
def test_protection_is_reported_without_its_values(api, key, state, vault):
    client, _, _ = api(key=key, pinned=True)
    response = client.get("/api/config")
    body = response.json()
    assert body["configuration"]["key_state"] == state
    role = role_of(body, "Vault")
    assert (role["available"], role.get("unavailable_code")) == vault
    assert role["sse_approved"] is (state == "available")
    assert role_of(body, "Keys")["sse_kms_key_id_set"] is True
    text = response.text
    for hidden in ("encrypted", "gAAAA", "example-only", "alias/example", "key_check", "sse_roles"):
        assert hidden not in text
    for tag in PINNED["protection"]["sse_roles"].values():
        assert tag not in text


@pytest.mark.parametrize(
    "key,origins,expected",
    [
        (KEY_1, None, ("compatible", ["ENDPOINT_COMPATIBILITY"])),
        (KEY_1, "none", ("strict", [])),
        (KEY_2, None, ("compatible", [])),
    ],
)
def test_the_kept_private_access_is_a_warning_while_it_matters(api, monkeypatch, key, origins, expected):
    client, _, _ = api(key=key, pinned=True)
    if origins:
        monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", origins)
    shown = client.get("/api/config").json()["configuration"]
    assert (shown["endpoint_policy"], shown["warnings"]) == expected


# --- Saving ---


def test_the_first_of_two_administrators_wins(api):
    client, headers, _ = api()
    page = client.get("/api/config")
    saving = {**headers, "If-Match": page.headers["etag"]}
    first = client.post("/api/config", json={**sent_back(page.json()), "max_file_size": 2048}, headers=saving)
    assert first.status_code == 200
    assert first.headers["etag"] == '"asm-config-2"' and first.headers["cache-control"] == "no-store"
    assert first.json() == {
        "message": "Configuration updated successfully",
        "removed_mapping_rules": [],
        "generation": "2",
        "config": client.get("/api/config").json(),
    }
    before = rows()
    second = client.post("/api/config", json={**sent_back(page.json()), "max_file_size": 4096}, headers=saving)
    assert second.status_code == 412
    assert second.json()["detail"] == {
        "code": "CONFIG_CONFLICT",
        "message": "Configuration changed since you opened this page. Reload it before saving.",
        "current_generation": "2",
    }
    assert rows() == before and config.load_config()["max_file_size"] == 2048


def save_page(client, headers, body):
    """Save over the version in `body` and return the page the answer carries."""
    sent = {**headers, "If-Match": f'"asm-config-{body["generation"]}"'}
    response = client.post("/api/config", json=sent_back(body), headers=sent)
    assert response.status_code == 200, response.text
    assert response.json()["config"] == client.get("/api/config").json()
    return response.json()["config"]


def test_a_removed_role_does_not_come_back_through_the_answer_to_its_removal(api):
    """A page that goes on from that answer must not restore the SSO rule for a later namesake."""
    team = {"name": "Team", "type": "default"}
    client, headers, store = api(DEFAULT, team)
    rules = [{"claim": "groups", "value": "team", "roles": ["Team"]}]
    store.change(auth={"oidc": {"role_mapping": {"rules": rules}}})

    page = client.get("/api/config").json()
    assert page["auth"]["oidc"]["role_mapping"]["rules"] == rules
    page = save_page(client, headers, {**page, "roles": [role_of(page, "Default")]})
    assert page["auth"]["oidc"]["role_mapping"]["rules"] == []
    page = save_page(client, headers, {**page, "max_file_size": 4096})
    page = save_page(client, headers, {**page, "roles": [*page["roles"], team]})
    assert role_of(page, "Team")["available"] is True
    assert config.load_config()["auth"]["oidc"]["role_mapping"]["rules"] == []


def test_the_answer_to_a_save_keeps_a_role_waiting_for_approval(api):
    client, headers, _ = api(key=KEY_1)
    page = client.get("/api/config").json()
    page = save_page(client, headers, {**page, "roles": [*page["roles"], {**VAULT, "secret_access_key": SECRET}]})
    assert SECRET not in json.dumps(page)
    role_of(page, "Vault")["description"] = "edited"
    page = save_page(client, headers, page)
    # Nothing changed the last time, so the version stays.
    assert save_page(client, headers, page) == page
    vault = role_of(page, "Vault")
    assert vault["description"] == "edited"
    assert (vault["available"], vault["sse_approved"]) == (False, False)
    assert vault["unavailable_code"] == "ROLE_OPERATOR_APPROVAL_REQUIRED"


def test_the_answer_to_a_save_is_what_it_stored_not_what_came_after(api, monkeypatch):
    client, headers, store = api()
    publish = config.publish_web_update

    def overtaken(*args, **kwargs):
        published = publish(*args, **kwargs)
        store.generation = published.generation
        store.change(max_file_size=4096)
        return published

    monkeypatch.setattr(config, "publish_web_update", overtaken)
    page = {**sent_back(client.get("/api/config").json()), "max_file_size": 2048}
    saved = client.post("/api/config", json=page, headers=headers)
    assert saved.headers["etag"] == '"asm-config-2"'
    assert (saved.json()["config"]["generation"], saved.json()["config"]["max_file_size"]) == ("2", 2048)
    later = client.get("/api/config").json()
    assert (later["generation"], later["max_file_size"]) == ("3", 4096)


def test_a_save_without_a_precondition_applies_to_the_latest_settings(api):
    client, headers, store = api()
    store.change(max_file_size=2048)
    saved = client.post("/api/config", json={"schema_version": 2, "roles": [DEFAULT]}, headers=headers)
    assert (saved.status_code, saved.json()["generation"]) == (200, "3")
    assert config.load_config()["max_file_size"] == 2048


@pytest.mark.parametrize(
    "tags",
    [
        ["*"],
        ['W/"asm-config-1"'],
        ["asm-config-1"],
        ['"asm-config-01"'],
        ['"asm-config-x"'],
        ['"asm-config-1", "asm-config-2"'],
        ['"asm-config-1"', '"asm-config-1"'],
        [""],
    ],
)
def test_only_one_strong_tag_of_this_instance_is_a_precondition(api, tags):
    client, headers, _ = api()
    sent = [*headers.items(), *(("If-Match", tag) for tag in tags)]
    response = client.post("/api/config", json={"schema_version": 2, "roles": [DEFAULT]}, headers=sent)
    assert refusal(response) == (400, "CONFIG_PRECONDITION_INVALID")
    assert response.json()["detail"]["message"] == (
        "If-Match must contain one configuration ETag returned by this instance."
    )
    assert rows()[0][0] == 1


@pytest.mark.parametrize("key", [KEY_1, KEY_2], ids=["key", "key-outage"])
def test_a_page_sent_back_unchanged_keeps_every_role_as_stored(api, key):
    """Also the unusable ones: their stored secret, approval and key ID come out byte for byte."""
    client, headers, _ = api(key=key, pinned=True)
    page = client.get("/api/config")
    body = {**sent_back(page.json()), "max_file_size": 4096}
    saved = client.post("/api/config", json=body, headers={**headers, "If-Match": page.headers["etag"]})
    assert saved.status_code == 200, saved.text
    stored = json.loads(rows()[2])
    assert stored["config"]["roles"] == PINNED["config"]["roles"]
    assert stored["protection"]["sse_roles"] == PINNED["protection"]["sse_roles"]
    assert stored["config"]["max_file_size"] == 4096


def test_a_damaged_role_is_repaired_by_a_change_and_kept_without_one(api):
    """What no client may send (a marker, a misplaced envelope) is not shown either."""
    damaged = {**DEFAULT, "name": "Damaged", "available": True, "description": {"encrypted": {"token": "lost"}}}
    client, headers, _ = api(DEFAULT, damaged)
    page = client.get("/api/config").json()
    shown = role_of(page, "Damaged")
    assert shown["available"] is False and "description" not in shown

    def save(body):
        response = client.post("/api/config", json=body, headers=headers)
        assert response.status_code == 200, response.text
        return role_of(json.loads(rows()[2])["config"], "Damaged")

    body = {**sent_back(page), "max_file_size": 4096}
    assert save(body) == damaged
    role_of(body, "Damaged")["description"] = "repaired"
    assert save(body) == {**DEFAULT, "name": "Damaged", "description": "repaired"}
    assert role_of(client.get("/api/config").json(), "Damaged")["available"] is True


@pytest.mark.parametrize("content", [b"{", b"[]", b'{"roles": [], "roles": []}', b'{"roles": [], "x": NaN}', b""])
def test_a_body_that_is_not_one_json_object_is_refused(api, content):
    client, headers, _ = api()
    sent = {**headers, "Content-Type": "application/json"}
    response = client.post("/api/config", content=content, headers=sent)
    assert refusal(response) == (400, "CONFIG_INVALID_JSON")
    assert response.json()["detail"]["message"] == "Configuration must be a valid JSON object."


@pytest.mark.parametrize("store,expected", [(DatabaseStore, dict), (FileStore, str)])
def test_a_body_over_the_limit_is_refused(api, store, expected):
    client, headers, _ = api(store=store)
    response = client.post("/api/config", json={"roles": [], "x": "a" * (1024 * 1024)}, headers=headers)
    assert response.status_code == 413
    detail = response.json()["detail"]
    assert isinstance(detail, expected)
    if expected is dict:
        assert detail == {
            "code": "CONFIG_TOO_LARGE",
            "message": "Configuration exceeds the supported size limit.",
        }


@pytest.mark.parametrize(
    "body,expected",
    [
        ({"schema_version": 3}, (422, "CONFIG_VERSION_UNSUPPORTED")),
        ({"schema_version": "2"}, (422, "CONFIG_VERSION_UNSUPPORTED")),
        ({"schema_version": 2, "mcp_oauth": {"enabled": True}}, (422, "CONFIG_OPERATOR_ONLY")),
        ({"schema_version": 2, "generation": "1"}, (422, "CONFIG_RUNTIME_FIELD")),
        ({"schema_version": 2, "roles": [{**DEFAULT, "sse_approved": True}]}, (422, "CONFIG_RUNTIME_FIELD")),
    ],
)
def test_what_a_web_client_may_not_send(api, body, expected):
    client, headers, _ = api()
    response = client.post("/api/config", json={"roles": [DEFAULT], **body}, headers=headers)
    assert refusal(response) == expected
    assert rows()[0][0] == 1


def test_a_new_secret_waits_for_the_right_key(api):
    client, headers, _ = api(key=KEY_2, pinned=True)
    body = sent_back(client.get("/api/config").json())
    body["roles"].append({**KEYED, "secret_access_key": SECRET})
    response = client.post("/api/config", json=body, headers=headers)
    assert refusal(response) == (503, "CONFIG_KEY_UNAVAILABLE")
    assert SECRET not in response.text


@pytest.mark.parametrize(
    "error,status,detail",
    [
        (
            configuration.DocumentError("CONFIG_SAVE_FAILED", "internal reason"),
            500,
            {"code": "CONFIG_SAVE_FAILED", "message": "Failed to update configuration. See the server logs."},
        ),
        (
            configuration.DocumentError("CONFIG_INVALID", "auth.oidc is not an object"),
            503,
            {
                "code": "CONFIG_INVALID",
                "message": "Configuration is invalid and was not applied: auth.oidc is not an object.",
            },
        ),
        (access.AuthenticationError("SESSION_EPOCH_MISMATCH", "x"), 401, "Invalid authentication credentials"),
        (access.AccessDenied("admin_required", "Admin privileges required"), 403, "Admin privileges required"),
        (configuration.ConfigUpdateError(400, "Duplicate role name: 'a'"), 400, "Duplicate role name: 'a'"),
    ],
)
def test_a_refused_publication_keeps_its_status(api, monkeypatch, error, status, detail):
    client, headers, _ = api()

    def refuse(*_args, **_kwargs):
        raise error

    monkeypatch.setattr(config, "publish_web_update", refuse)
    response = client.post("/api/config", json={"schema_version": 2, "roles": [DEFAULT]}, headers=headers)
    assert (response.status_code, response.json()["detail"]) == (status, detail)


# --- No buckets ---


def test_no_buckets_is_saved_by_a_versioned_client_and_reaches_nothing(api, monkeypatch):
    client, headers, _ = api(DEFAULT)

    def unexpected(*_args, **_kwargs):
        raise AssertionError("S3 was called")

    monkeypatch.setattr("another_s3_manager.s3_client.get_s3_client", unexpected)
    body = {"schema_version": 2, "roles": [{**DEFAULT, "allowed_buckets": []}]}
    assert client.post("/api/config", json=body, headers=headers).status_code == 200
    assert role_of(client.get("/api/config").json(), "Default")["allowed_buckets"] == []

    buckets = client.get("/api/buckets", params={"role": "Default"})
    assert (buckets.status_code, buckets.json()) == (200, [])
    files = client.get("/api/buckets/data/files", params={"path": "", "role": "Default"})
    assert files.status_code == 403
    link = client.get("/api/buckets/data/presigned", params={"path": "a.txt", "role": "Default"})
    assert link.status_code == 403
    # The role itself stays: it is still listed and can be granted.
    assert "Default" in client.get("/api/me").json()["allowed_roles"]


@pytest.mark.parametrize("sent", [{"allowed_buckets": []}, {"allowed_buckets": None}, {}])
def test_an_old_client_can_not_reopen_a_role_without_buckets(api, sent):
    client, headers, _ = api(DEFAULT, CLOSED)
    old = {"roles": [DEFAULT, {"name": "Closed", "type": "default", **sent}]}
    # A fresh precondition does not help: the client reads the value wrongly, not a stale one.
    response = client.post("/api/config", json=old, headers={**headers, "If-Match": '"asm-config-1"'})
    assert refusal(response) == (422, "CONFIG_VERSION_REQUIRED")
    assert response.json()["detail"]["message"] == (
        "This configuration contains No buckets access rules. Use a client that sends schema_version 2."
    )
    assert role_of(json.loads(rows()[2])["config"], "Closed") == CLOSED


@pytest.mark.parametrize(
    "roles,stored",
    [
        ([DEFAULT], None),
        ([DEFAULT, {**CLOSED, "allowed_buckets": ["data"]}], ["data"]),
    ],
)
def test_an_old_client_may_still_remove_or_narrow_such_a_role(api, roles, stored):
    client, headers, _ = api(DEFAULT, CLOSED)
    assert client.post("/api/config", json={"roles": roles}, headers=headers).status_code == 200
    found = [role.get("allowed_buckets") for role in config.load_config()["roles"] if role["name"] == "Closed"]
    assert found == ([] if stored is None else [stored])


def test_an_old_page_saves_what_it_was_shown(api):
    """1.8 sends every field back, the markers it does not know included, and [] for every bucket."""
    client, headers, _ = api(DEFAULT)
    page = client.get("/api/config").json()
    del page["schema_version"]
    page["roles"][0]["allowed_buckets"] = []
    response = client.post("/api/config", json=page, headers=headers)
    assert response.status_code == 200, response.text
    assert config.load_config()["roles"] == [{**DEFAULT, "allowed_buckets": None}]


def test_a_versioned_save_is_refused_while_config_json_is_the_authority(api):
    """The file would read its empty list as every bucket."""
    client, headers, _ = api(store=FileStore)
    before = config.CONFIG_FILE.read_bytes()
    body = {"schema_version": 2, "roles": [{**DEFAULT, "allowed_buckets": []}]}
    response = client.post("/api/config", json=body, headers=headers)
    assert refusal(response) == (422, "CONFIG_VERSION_UNSUPPORTED")
    assert config.CONFIG_FILE.read_bytes() == before


# --- Export ---


def exported(client):
    response = client.get("/api/config/export")
    assert response.status_code == 200
    assert response.headers["content-disposition"] == "attachment; filename=config.redacted.json"
    assert response.headers["cache-control"] == "no-store"
    body = response.json()
    assert (body["schema_version"], body["redacted"]) == (2, True)
    return response.text, body


def test_the_export_of_config_json_has_no_secret_and_the_new_bucket_meaning(api):
    keyed = {**KEYED, "secret_access_key": SECRET, "allowed_buckets": []}
    client, _, _ = api(DEFAULT, keyed, store=FileStore)
    text, body = exported(client)
    assert SECRET not in text
    assert role_of(body, "Keyed") == {**KEYED, "allowed_buckets": None}


@pytest.mark.parametrize("key", [KEY_1, KEY_2])
def test_the_export_of_the_stored_settings_has_no_secret_and_no_protection_data(api, key):
    client, _, _ = api(key=key, pinned=True)
    text, body = exported(client)
    for hidden in ("encrypted", "gAAAA", "protection", "key_check", "example-only", "alias/example"):
        assert hidden not in text
    assert [role["name"] for role in body["roles"]] == ["Vault", "Keys", "Plain"]
    assert "secret_access_key" not in role_of(body, "Vault")
    keys = role_of(body, "Keys")
    assert keys["sse_kms_key_id_set"] is True and "sse_kms_key_id" not in keys


def test_one_damaged_role_does_not_block_the_export(api):
    damaged = {**DEFAULT, "name": "Damaged", "sse_approved": True, "region": {"encrypted": {"token": "lost"}}}
    client, _, _ = api(DEFAULT, damaged)
    _, body = exported(client)
    assert body["roles"] == [DEFAULT, {**DEFAULT, "name": "Damaged"}]


def test_the_export_sent_back_changes_nothing_but_defaults(api):
    client, headers, _ = api(key=KEY_1, pinned=True)
    _, body = exported(client)
    assert client.post("/api/config", json=body, headers=headers).status_code == 200
    stored = json.loads(rows()[2])
    assert stored["config"]["roles"] == PINNED["config"]["roles"]
    assert stored["protection"] == PINNED["protection"]
