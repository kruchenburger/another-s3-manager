"""Config: role encryption resolution, validation, env bootstrap and saves (ASM-85, spec 2.1-2.3)."""

import json
import string

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from another_s3_manager import configuration, control_record, s3_client, storage, users
from another_s3_manager.configuration import service
from tests.configuration.stored_config import rows
from tests.settings_store import import_settings, own_settings, sent_back
from tests.test_main import login

KEY = "0123456789abcdef0123456789abcdef"  # exactly 32 bytes
KMS_ID = "alias/team-kms-key-7f3a"
SECRET = "file-role-secret-value"


@pytest.fixture
def config():
    import another_s3_manager.config as config_module

    return config_module


def write(config, roles):
    config.CONFIG_FILE.write_text(json.dumps({"roles": roles}), encoding="utf-8")


def store(config, monkeypatch, *roles):
    """Database mode, with these roles of a 1.x file."""
    write(config, roles)
    import_settings(monkeypatch)


def compat_role(**fields):
    return {
        "name": "minio",
        "type": "s3_compatible",
        "access_key_id": "AK",
        "secret_access_key": SECRET,
        "endpoint_url": "https://minio.example:9000",
        **fields,
    }


SSE_C_ENV = {
    "S3_1_NAME": "local",
    "S3_1_ENDPOINT": "minio.example:9000",
    "S3_1_ACCESS_KEY_ID": "smokeadmin",
    "S3_1_SECRET_ACCESS_KEY": "Sm0ke-Secret-9f2c",
    "SSE_TYPE": "SSE-C",
}


def set_env(monkeypatch, values):
    for key, value in values.items():
        monkeypatch.setenv(key, value)


def test_resolves_key_from_the_role_variable(config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    enc = config.resolve_role_encryption(compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO"))
    assert enc == storage.Encryption(mode="SSE-C", customer_key=KEY.encode())


@pytest.mark.parametrize(
    ("name", "variable"),
    [
        ("minio", "ASM_SSE_KEY_MINIO"),
        ("team-a", "ASM_SSE_KEY_TEAM_A"),
        ("Prod R2.eu", "ASM_SSE_KEY_PROD_R2_EU"),
        ("Default", "ASM_SSE_KEY_DEFAULT"),
        ("ключ", "ASM_SSE_KEY_____"),
    ],
)
def test_sse_key_env_is_derived_from_the_role_name(config, name, variable):
    assert config.sse_key_env_for(name) == variable


@pytest.mark.parametrize(
    "variable",
    ["SSE_KEY", "ASM_SSE_KEY_OTHER", "JWT_SECRET_KEY", "OIDC_CLIENT_SECRET", "asm_sse_key_minio", "ASM_SSE_KEY_"],
)
def test_file_role_may_name_only_its_own_variable(config, monkeypatch, variable):
    monkeypatch.setenv(variable, KEY)
    role = compat_role(sse_type="SSE-C", sse_customer_key_env=variable)
    with pytest.raises(storage.InvalidEncryption) as caught:
        config.resolve_role_encryption(role, from_env=False)
    assert str(caught.value) == (
        "sse_customer_key_env: must be ASM_SSE_KEY_MINIO: a role reads its SSE-C key only from the variable named after it"
    )
    assert KEY not in str(caught.value)


def test_env_role_reads_only_sse_key(config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_LOCAL", KEY)
    role = compat_role(name="local", sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_LOCAL")
    with pytest.raises(storage.InvalidEncryption) as caught:
        config.resolve_role_encryption(role, from_env=True)
    assert "must be SSE_KEY" in str(caught.value)


@pytest.mark.parametrize("variable", ["SSE_KEY", "ASM_SSE_KEY_OTHER"])
def test_post_file_role_naming_a_foreign_key_variable_422(app_client, stored_settings, config, monkeypatch, variable):
    """An admin who controls a role's endpoint can't make ASM send the operator's or another role's key there."""
    monkeypatch.setenv(variable, KEY)
    _, headers = login(app_client)
    payload = own_settings()
    payload["roles"].append(compat_role(sse_type="SSE-C", sse_customer_key_env=variable))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"] == (
        "role 'minio': sse_customer_key_env: must be ASM_SSE_KEY_MINIO: "
        "a role reads its SSE-C key only from the variable named after it"
    )
    assert KEY not in response.text
    assert "minio" not in rows()[2]


def test_post_file_role_with_its_own_unset_variable_saves(app_client, stored_settings, config, monkeypatch):
    """The admin chooses SSE-C first; the operator then sets ASM_SSE_KEY_MINIO and approves the connection."""
    monkeypatch.delenv("ASM_SSE_KEY_MINIO", raising=False)
    _, headers = login(app_client)
    payload = own_settings()
    payload["roles"].append(compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO"))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    stored = next(role for role in json.loads(rows()[2])["config"]["roles"] if role["name"] == "minio")
    assert stored["sse_customer_key_env"] == "ASM_SSE_KEY_MINIO"
    assert config.load_config().unavailable_roles["minio"][0] == "ROLE_OPERATOR_APPROVAL_REQUIRED"
    # Without the key the role refuses requests too, naming the variable.
    with pytest.raises(storage.InvalidEncryption, match="ASM_SSE_KEY_MINIO: is not set"):
        config.resolve_role_encryption(stored)


# ---- SSE-C roles whose connection the operator approved ----

MANAGED = {"sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_MINIO"}
OPERATOR_ONLY = {
    "code": "CONFIG_OPERATOR_ONLY",
    "message": "This setting is controlled by the operator. Change it with `asm config` or in the managed file.",
}


def _post_roles(app_client, config, roles):
    _, headers = login(app_client)
    payload = own_settings()
    payload["roles"] = roles
    return app_client.post("/api/config", json=payload, headers=headers)


def test_a_role_created_on_the_web_never_gets_the_key_of_the_environment(
    app_client, stored_settings, config, monkeypatch
):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    response = _post_roles(app_client, config, [compat_role(**MANAGED)])
    assert response.status_code == 200, response.text
    assert KEY not in response.text
    # It waits for `asm config approve-sse`; until then no request leaves, so no key does.
    assert config.load_config().unavailable_roles["minio"][0] == "ROLE_OPERATOR_APPROVAL_REQUIRED"
    with pytest.raises(s3_client.RoleUnavailableError):
        s3_client.admit("minio", {"username": "admin", "is_admin": True}, "bucket")


# Refused for every SSE-C role, before the approval is looked at.
NO_TLS = "role 'minio': endpoint: SSE-C sends the key with every request; use an HTTPS endpoint"
NO_CHECKS = (
    "role 'minio': verify_ssl: SSE-C sends the key with every request; keep certificate checks on "
    "(trust a self-signed endpoint with AWS_CA_BUNDLE)"
)


@pytest.mark.parametrize(
    "change,detail",
    [
        ({"endpoint_url": "https://attacker.example"}, OPERATOR_ONLY),
        ({"use_ssl": False}, NO_TLS),
        ({"verify_ssl": False}, NO_CHECKS),
        ({"region": "us-west-2"}, OPERATOR_ONLY),
        ({"addressing_style": "path"}, OPERATOR_ONLY),
        ({"access_key_id": "OTHER"}, OPERATOR_ONLY),
        ({"secret_access_key": "other-secret"}, OPERATOR_ONLY),
        ({"sse_type": "SSE-S3", "sse_customer_key_env": None}, OPERATOR_ONLY),
        ({"profile_name": "prod"}, OPERATOR_ONLY),
        # The S3 client reads these as false, so they change a missing (true) flag.
        ({"verify_ssl": ""}, NO_CHECKS),
        ({"verify_ssl": "off"}, NO_CHECKS),
        ({"use_ssl": "0"}, NO_TLS),
        ({"path_style": "true"}, OPERATOR_ONLY),
        # The approval covers the stored definition, so even a default spelled out is a change.
        ({"verify_ssl": True}, OPERATOR_ONLY),
        ({"addressing_style": "auto"}, OPERATOR_ONLY),
    ],
)
def test_web_cannot_change_connection_of_an_approved_role(app_client, config, monkeypatch, change, detail):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    store(config, monkeypatch, compat_role(**MANAGED))
    before = rows()
    edited = {key: value for key, value in {**compat_role(**MANAGED), **change}.items() if value is not None}
    response = _post_roles(app_client, config, [edited])
    assert response.status_code == 422, response.text
    assert response.json()["detail"] == detail
    assert rows() == before


def test_web_can_edit_description_buckets_and_delete_of_an_approved_role(app_client, config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    store(config, monkeypatch, compat_role(**MANAGED))
    # As the SPA sends it: the connection as GET returned it, the secret blank (kept).
    edited = {
        **compat_role(**MANAGED),
        "secret_access_key": "",
        "description": "new",
        "allowed_buckets": ["reports"],
        "allow_delete": False,
    }
    response = _post_roles(app_client, config, [edited])
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved["description"] == "new" and saved["allow_delete"] is False
    assert saved["allowed_buckets"] == ["reports"]
    assert saved["secret_access_key"] == SECRET
    assert config.load_config().unavailable_roles == {}


def test_web_can_delete_an_approved_role_but_not_recreate_its_approval(app_client, config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    store(config, monkeypatch, compat_role(**MANAGED), compat_role(name="other"))
    assert _post_roles(app_client, config, [compat_role(name="other", secret_access_key="")]).status_code == 200
    recreated = compat_role(**MANAGED)
    response = _post_roles(app_client, config, [compat_role(name="other", secret_access_key=""), recreated])
    assert response.status_code == 200, response.text
    assert config.load_config().unavailable_roles["minio"][0] == "ROLE_OPERATOR_APPROVAL_REQUIRED"


def test_get_config_marks_an_approved_role(app_client, config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    store(
        config,
        monkeypatch,
        compat_role(**MANAGED),
        compat_role(name="other", sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_OTHER"),
    )
    _, headers = login(app_client)
    roles = {r["name"]: r for r in app_client.get("/api/config", headers=headers).json()["roles"]}
    assert (roles["minio"]["available"], roles["minio"]["sse_approved"]) == (True, True)
    assert (roles["other"]["available"], roles["other"]["sse_approved"]) == (False, False)


def test_the_approval_does_not_apply_to_a_managed_file(config, monkeypatch):
    """The operator edits the file: loading a changed SSE-C role is fine."""
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    write(config, [compat_role(endpoint_url="https://moved.example", **MANAGED)])
    assert config.load_config(force_reload=True)["roles"][0]["endpoint_url"] == "https://moved.example"


# ---- Key variable collisions and names without A-Z/0-9 (item 2) ----


@pytest.mark.parametrize(("first", "second"), [("a-b", "a_b"), ("Team A", "team-a"), ("ключ", "замк")])
def test_two_sse_c_roles_on_one_variable_refused(config, first, second):
    roles = [
        compat_role(name=first, sse_type="SSE-C", sse_customer_key_env=config.sse_key_env_for(first)),
        compat_role(name=second, sse_type="SSE-C", sse_customer_key_env=config.sse_key_env_for(second)),
    ]
    with pytest.raises(ValueError) as caught:
        config.check_roles_encryption(roles)
    if first == "ключ":
        assert "rename the role" in str(caught.value)
    else:
        assert str(caught.value) == (
            f"role '{second}': its SSE-C key variable {config.sse_key_env_for(second)} is also the variable "
            f"of role '{first}'; rename one of them"
        )
    write(config, roles)
    with pytest.raises(config.ConfigInvalid):
        config.load_config(force_reload=True)


def test_same_variable_is_fine_when_only_one_role_uses_sse_c(config):
    config.check_roles_encryption(
        [compat_role(name="a-b", sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_A_B"), compat_role(name="a_b")]
    )


def test_sse_c_name_without_letters_or_digits_refused(app_client, stored_settings, config):
    response = _post_roles(
        app_client, config, [compat_role(name="ключ", sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_____")]
    )
    assert response.status_code == 422
    assert response.json()["detail"] == (
        "role 'ключ': name: SSE-C reads its key from a variable named after the role, so the name needs "
        "a letter A-Z or a digit; rename the role"
    )


# ---- Unverified TLS (item 3) ----


def test_post_sse_c_with_verify_off_422(app_client, stored_settings, config):
    response = _post_roles(
        app_client, config, [compat_role(verify_ssl=False, sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO")]
    )
    assert response.status_code == 422
    assert "verify_ssl" in response.json()["detail"] and "AWS_CA_BUNDLE" in response.json()["detail"]


def test_env_sse_c_with_skip_verification_refused_at_bootstrap(config, monkeypatch):
    set_env(monkeypatch, {**SSE_C_ENV, "SSE_KEY": KEY, "S3_1_SKIP_SSL_VERIFICATION": "true"})
    report = config.env_bootstrap()
    assert report.roles == ()
    assert len(report.errors) == 1
    assert report.errors[0].startswith("S3_1_SKIP_SSL_VERIFICATION: SSE-C sends the key with every request")


# ---- Clearing a stored KMS key ID (item 5) ----


@pytest.mark.parametrize("sent", [{}, {"sse_kms_key_id": ""}, {"sse_kms_key_id": "***REDACTED***"}])
def test_clear_flag_drops_the_stored_kms_key_id(app_client, config, monkeypatch, sent):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    edited = {**compat_role(sse_type="SSE-KMS", secret_access_key=""), **sent, "sse_kms_key_id_clear": True}
    response = _post_roles(app_client, config, [edited])
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert "sse_kms_key_id" not in saved and "sse_kms_key_id_clear" not in saved
    assert saved["sse_type"] == "SSE-KMS"


def test_clear_flag_keeps_a_newly_sent_kms_key_id(app_client, config, monkeypatch):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    edited = {
        **compat_role(sse_type="SSE-KMS", secret_access_key=""),
        "sse_kms_key_id": "alias/new",
        "sse_kms_key_id_clear": True,
    }
    assert _post_roles(app_client, config, [edited]).status_code == 200
    assert _saved_role(config)["sse_kms_key_id"] == "alias/new"


def test_clear_flag_must_be_boolean(app_client, config, monkeypatch):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    edited = {**compat_role(sse_type="SSE-KMS", secret_access_key=""), "sse_kms_key_id_clear": "yes"}
    response = _post_roles(app_client, config, [edited])
    assert response.status_code == 422
    assert _saved_role(config)["sse_kms_key_id"] == KMS_ID


def test_switching_kms_off_may_also_clear_the_key_id(app_client, config, monkeypatch):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    change = {"sse_type": "SSE-S3", "sse_kms_key_id": "", "sse_kms_key_id_clear": True}
    response = _post_roles(app_client, config, [compat_role(**change)])
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved["sse_type"] == "SSE-S3" and not saved.keys() & {"sse_kms_key_id", "sse_kms_key_id_clear"}


def test_an_unexpected_failure_of_a_save_changes_nothing_and_says_so(app_client, config, monkeypatch, caplog):
    team = {"name": "Team", "type": "default"}
    store(config, monkeypatch, compat_role(), team)
    login(app_client)  # the first sign-in creates the administrator
    users.create_user("member", "hash", allowed_roles=["Team"], must_change_password=False)
    before = rows()

    def fail(*_args):
        raise KeyError(SECRET)

    monkeypatch.setattr(service, "_write", fail)  # after the grants of the removed role are gone
    response = _post_roles(app_client, config, [compat_role()])
    assert response.status_code == 500
    assert response.json() == {
        "detail": {"code": "CONFIG_SAVE_FAILED", "message": "Failed to update configuration. See the server logs."}
    }
    assert rows() == before and users.get_user_by_username("member")["allowed_roles"] == ["Team"]
    assert "The configuration could not be saved (KeyError in fail:" in caplog.text and SECRET not in caplog.text


# ---- Startup (smoke finding) ----


def check_startup(config):
    """What a start in managed mode refuses, before it touches the schema."""
    config.check_startup(control_record.ControlRecord("managed", control_record.FRESH))


def test_missing_key_never_stops_startup(config, monkeypatch):
    """Fail closed per role: startup only warns (missing_sse_keys); the role refuses its requests."""
    monkeypatch.delenv("ASM_SSE_KEY_MINIO", raising=False)
    write(config, [compat_role(**MANAGED)])
    config.load_config(force_reload=True)
    check_startup(config)
    assert config.missing_sse_keys(own_settings()["roles"]) == [("minio", "ASM_SSE_KEY_MINIO")]


@pytest.mark.parametrize(
    "fields",
    [
        {"use_ssl": False},
        {"verify_ssl": False},
        {"sse_type": "SSE-X"},
    ],
)
def test_unsafe_or_malformed_setups_stop_startup(config, fields):
    write(config, [compat_role(**{**MANAGED, **fields})])
    with pytest.raises(configuration.OperatorRefusal, match="^The managed configuration file .*: role 'minio'"):
        check_startup(config)


def test_short_key_stops_startup(config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", "k" * 31)
    write(config, [compat_role(**MANAGED)])
    with pytest.raises(configuration.OperatorRefusal, match="exactly 32 bytes"):
        check_startup(config)


def test_env_sse_c_without_key_starts_with_a_warning(config, monkeypatch):
    set_env(monkeypatch, SSE_C_ENV)
    report = config.env_bootstrap()
    assert report.errors == ()
    (role,) = report.roles
    assert role["sse_customer_key_env"] == "SSE_KEY"
    assert any("SSE_TYPE=SSE-C without SSE_KEY" in line for line in report.warnings)
    with pytest.raises(storage.InvalidEncryption, match="SSE_KEY: is not set"):
        config.resolve_role_encryption(role)


def test_startup_check_ignores_unparsable_files(config):
    config.CONFIG_FILE.write_text("{not json", encoding="utf-8")
    check_startup(config)


def test_presign_service_answers_for_a_role_without_its_key(config, monkeypatch):
    monkeypatch.delenv("ASM_SSE_KEY_MINIO", raising=False)
    cfg = {"roles": [compat_role(**MANAGED), compat_role(name="plain")]}
    with pytest.raises(storage.PresignUnavailable):
        config.require_role_presign_allowed("minio", cfg)
    config.require_role_presign_allowed("plain", cfg)
    config.require_role_presign_allowed("unknown", cfg)


def test_file_role_naming_sse_key_is_config_invalid(config, monkeypatch):
    monkeypatch.setenv("SSE_KEY", KEY)
    write(config, [compat_role(sse_type="SSE-C", sse_customer_key_env="SSE_KEY")])
    with pytest.raises(config.ConfigInvalid) as caught:
        config.load_config(force_reload=True)
    assert "must be ASM_SSE_KEY_MINIO" in str(caught.value)


def test_missing_variable_is_not_config_invalid(config):
    """Reloads accept it (the role refuses its requests); startup refuses it (see below)."""
    write(config, [compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO")])
    config.load_config(force_reload=True)


@pytest.mark.parametrize(
    ("fields", "reason"),
    [
        ({"sse_type": "AES256"}, "sse_type: must be SSE-S3, SSE-KMS or SSE-C"),
        ({"sse_type": "SSE-S3", "sse_kms_key_id": KMS_ID}, "sse_kms_key_id: is allowed only with sse_type SSE-KMS"),
        (
            {"sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_MINIO", "endpoint_url": "http://minio:9000"},
            "endpoint: SSE-C sends the key with every request; use an HTTPS endpoint",
        ),
    ],
)
def test_invalid_file_role_is_config_invalid(config, monkeypatch, fields, reason):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    write(config, [compat_role(**fields)])
    with pytest.raises(config.ConfigInvalid) as caught:
        config.load_config(force_reload=True)
    assert str(caught.value) == f"role 'minio': {reason}"
    assert KMS_ID not in str(caught.value) and KEY not in str(caught.value)


def test_post_invalid_role_422(app_client, stored_settings, config):
    _, headers = login(app_client)
    payload = own_settings()
    payload["roles"].append(compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO", use_ssl=False))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"] == (
        "role 'minio': endpoint: SSE-C sends the key with every request; use an HTTPS endpoint"
    )
    assert "minio" not in rows()[2]


def test_short_key_in_the_environment_is_config_invalid(config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", "k" * 31)
    write(config, [compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO")])
    with pytest.raises(config.ConfigInvalid) as caught:
        config.load_config(force_reload=True)
    assert str(caught.value) == (
        "role 'minio': ASM_SSE_KEY_MINIO: the SSE-C key must be exactly 32 bytes (the value's UTF-8 bytes, not base64)"
    )


@pytest.mark.parametrize("key", ["k" * 31, "k" * 33, "é" * 32])
def test_env_sse_c_bad_key_refused_at_bootstrap(config, monkeypatch, key):
    set_env(monkeypatch, {**SSE_C_ENV, "SSE_KEY": key})
    report = config.env_bootstrap()
    assert report.errors == ("SSE_KEY: the SSE-C key must be exactly 32 bytes (the value's UTF-8 bytes, not base64)",)
    assert report.roles == () and report.sources == ()
    assert config.env_roles() == ()


def test_env_sse_c_http_endpoint_refused(config, monkeypatch):
    set_env(monkeypatch, {**SSE_C_ENV, "SSE_KEY": KEY, "S3_1_USE_SSL": "false"})
    report = config.env_bootstrap()
    assert report.errors == ("S3_1_*: SSE-C sends the key with every request; use an HTTPS endpoint",)
    assert report.roles == ()


def test_env_sse_c_valid_key_publishes_role_without_the_key(config, monkeypatch):
    set_env(monkeypatch, {**SSE_C_ENV, "SSE_KEY": KEY})
    report = config.env_bootstrap()
    assert report.errors == ()
    (role,) = report.roles
    assert role["sse_type"] == "SSE-C" and role["sse_customer_key_env"] == "SSE_KEY"
    assert KEY not in json.dumps(role)
    # The S3 client resolves without from_env: the env role's name selects SSE_KEY.
    assert config.resolve_role_encryption(role).customer_key == KEY.encode()


def _saved_role(config, name="minio"):
    """The role as it is stored, with readable secrets."""
    role = next(role for role in json.loads(rows()[2])["config"]["roles"] if role["name"] == name)
    opened = next(role for role in own_settings()["roles"] if role["name"] == name)
    return {key: opened[key] if key in config.ROLE_SECRET_FIELDS else value for key, value in role.items()}


def test_omitted_sse_fields_preserved_on_save(app_client, config, monkeypatch):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    _, headers = login(app_client)
    payload = {"roles": [{key: value for key, value in compat_role().items() if key != "secret_access_key"}]}
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved["sse_type"] == "SSE-KMS" and saved["sse_kms_key_id"] == KMS_ID


def test_explicit_null_turns_encryption_off(app_client, config, monkeypatch):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    _, headers = login(app_client)
    payload = {"roles": [compat_role(sse_type=None)]}
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved.get("sse_type") is None and "sse_kms_key_id" not in saved
    assert config.resolve_role_encryption(saved).mode is None


@pytest.mark.parametrize("blank", ["", "  ", "***REDACTED***", None])
def test_kms_key_id_preserved_on_blank(app_client, config, monkeypatch, blank):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    _, headers = login(app_client)
    payload = {"roles": [compat_role(sse_type="SSE-KMS", sse_kms_key_id=blank)]}
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    assert _saved_role(config)["sse_kms_key_id"] == KMS_ID


def test_kms_key_id_blank_on_new_role_means_default_key(app_client, stored_settings, config):
    _, headers = login(app_client)
    payload = own_settings()
    payload["roles"].append(compat_role(sse_type="SSE-KMS", sse_kms_key_id=""))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved["sse_type"] == "SSE-KMS" and "sse_kms_key_id" not in saved


def test_kms_key_id_replaced_when_sent_and_dropped_when_mode_changes(app_client, config, monkeypatch):
    store(config, monkeypatch, compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID))
    _, headers = login(app_client)
    response = app_client.post(
        "/api/config", json={"roles": [compat_role(sse_type="SSE-KMS", sse_kms_key_id=" alias/new ")]}, headers=headers
    )
    assert response.status_code == 200, response.text
    assert _saved_role(config)["sse_kms_key_id"] == "alias/new"
    response = app_client.post("/api/config", json={"roles": [compat_role(sse_type="SSE-S3")]}, headers=headers)
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved["sse_type"] == "SSE-S3" and "sse_kms_key_id" not in saved


def test_env_role_unchanged_accepts_hidden_kms_key_id(app_client, stored_settings, config, monkeypatch):
    set_env(
        monkeypatch,
        {**SSE_C_ENV, "S3_1_ENDPOINT": "minio:9000", "S3_1_USE_SSL": "false", "SSE_TYPE": "KMS", "SSE_KEY": KMS_ID},
    )
    _, headers = login(app_client)
    shown = app_client.get("/api/config", headers=headers).json()
    env_role = shown["roles"][0]
    payload = {**sent_back(shown), "roles": [env_role, *sent_back(shown)["roles"][1:]]}
    assert env_role["sse_kms_key_id_set"] is True and "sse_kms_key_id" not in env_role
    assert KMS_ID not in json.dumps(shown)
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    env_role["sse_kms_key_id"] = "alias/a-guess"
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 422
    assert "a-guess" not in response.text


def test_role_secret_fields_single_list(config):
    assert config.ROLE_SECRET_FIELDS == ("secret_access_key", "sse_kms_key_id")
    synthesized = {
        "name": "e",
        "type": "default",
        "sse_type": "SSE-KMS",
        "secret_access_key": "s",
        "sse_kms_key_id": "k",
    }
    # Every listed field may come back hidden; any other value of one is refused.
    for field in config.ROLE_SECRET_FIELDS:
        sent = {key: value for key, value in synthesized.items() if key not in config.ROLE_SECRET_FIELDS}
        assert config._env_role_unchanged({**sent, field: "***REDACTED***"}, synthesized)
        assert not config._env_role_unchanged({**sent, field: "other"}, synthesized)


@settings(max_examples=60, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(
    key=st.text(alphabet=string.ascii_letters + string.digits + "/+=-_!@#%", min_size=8, max_size=48),
    sse_type=st.sampled_from(["SSE-C", "KMS"]),
    use_ssl=st.sampled_from(["true", "false"]),
)
def test_env_bootstrap_errors_never_contain_the_key(config, monkeypatch, key, sse_type, use_ssl):
    """The length and HTTPS refusals of an env SSE key name the variable, never its value."""
    set_env(
        monkeypatch,
        {**SSE_C_ENV, "SSE_TYPE": sse_type, "SSE_KEY": key + " " * (sse_type == "KMS"), "S3_1_USE_SSL": use_ssl},
    )
    report = config.env_bootstrap()
    for line in report.errors + report.warnings:
        assert key not in line
