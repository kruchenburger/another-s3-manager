"""Config: role encryption resolution, validation, env bootstrap and saves (ASM-85, spec 2.1-2.3)."""

import json
import string

import pytest
from hypothesis import HealthCheck, given, settings
from hypothesis import strategies as st

from another_s3_manager import storage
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
def test_post_file_role_naming_a_foreign_key_variable_422(app_client, config, monkeypatch, variable):
    """An admin who controls a role's endpoint can't make ASM send the operator's or another role's key there."""
    monkeypatch.setenv(variable, KEY)
    _, headers = login(app_client)
    payload = config.file_config()
    payload["roles"].append(compat_role(sse_type="SSE-C", sse_customer_key_env=variable))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"] == (
        "role 'minio': sse_customer_key_env: must be ASM_SSE_KEY_MINIO: "
        "a role reads its SSE-C key only from the variable named after it"
    )
    assert KEY not in response.text
    assert "minio" not in config.CONFIG_FILE.read_text(encoding="utf-8")


def test_post_file_role_with_its_own_variable_saves(app_client, config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", KEY)
    _, headers = login(app_client)
    payload = config.file_config()
    payload["roles"].append(compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO"))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    assert KEY not in config.CONFIG_FILE.read_text(encoding="utf-8")


def test_file_role_naming_sse_key_is_config_invalid(config, monkeypatch):
    monkeypatch.setenv("SSE_KEY", KEY)
    write(config, [compat_role(sse_type="SSE-C", sse_customer_key_env="SSE_KEY")])
    with pytest.raises(config.ConfigInvalid) as caught:
        config.load_config(force_reload=True)
    assert "must be ASM_SSE_KEY_MINIO" in str(caught.value)


def test_missing_variable_is_config_invalid_naming_it(config):
    write(config, [compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO")])
    with pytest.raises(config.ConfigInvalid) as caught:
        config.load_config(force_reload=True)
    assert str(caught.value) == ("role 'minio': ASM_SSE_KEY_MINIO: is not set; it must hold the 32-byte SSE-C key")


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


def test_post_invalid_role_422(app_client, config, monkeypatch):
    monkeypatch.setenv("ASM_SSE_KEY_MINIO", "k" * 31)
    _, headers = login(app_client)
    payload = config.file_config()
    payload["roles"].append(compat_role(sse_type="SSE-C", sse_customer_key_env="ASM_SSE_KEY_MINIO"))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 422
    assert response.json()["detail"] == (
        "role 'minio': ASM_SSE_KEY_MINIO: the SSE-C key must be exactly 32 bytes (the value's UTF-8 bytes, not base64)"
    )
    assert "minio" not in config.CONFIG_FILE.read_text(encoding="utf-8")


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
    stored = json.loads(config.CONFIG_FILE.read_text(encoding="utf-8"))
    return next(role for role in stored["roles"] if role["name"] == name)


def test_omitted_sse_fields_preserved_on_save(app_client, config, monkeypatch):
    write(config, [compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID)])
    _, headers = login(app_client)
    payload = {"roles": [{key: value for key, value in compat_role().items() if key != "secret_access_key"}]}
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved["sse_type"] == "SSE-KMS" and saved["sse_kms_key_id"] == KMS_ID


def test_explicit_null_turns_encryption_off(app_client, config, monkeypatch):
    write(config, [compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID)])
    _, headers = login(app_client)
    payload = {"roles": [compat_role(sse_type=None)]}
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved.get("sse_type") is None and "sse_kms_key_id" not in saved
    assert config.resolve_role_encryption(saved).mode is None


@pytest.mark.parametrize("blank", ["", "  ", "***REDACTED***", None])
def test_kms_key_id_preserved_on_blank(app_client, config, blank):
    write(config, [compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID)])
    _, headers = login(app_client)
    payload = {"roles": [compat_role(sse_type="SSE-KMS", sse_kms_key_id=blank)]}
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    assert _saved_role(config)["sse_kms_key_id"] == KMS_ID


def test_kms_key_id_blank_on_new_role_means_default_key(app_client, config):
    _, headers = login(app_client)
    payload = config.file_config()
    payload["roles"].append(compat_role(sse_type="SSE-KMS", sse_kms_key_id=""))
    response = app_client.post("/api/config", json=payload, headers=headers)
    assert response.status_code == 200, response.text
    saved = _saved_role(config)
    assert saved["sse_type"] == "SSE-KMS" and "sse_kms_key_id" not in saved


def test_kms_key_id_replaced_when_sent_and_dropped_when_mode_changes(app_client, config):
    write(config, [compat_role(sse_type="SSE-KMS", sse_kms_key_id=KMS_ID)])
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


def test_env_role_unchanged_accepts_hidden_kms_key_id(app_client, config, monkeypatch):
    set_env(
        monkeypatch,
        {**SSE_C_ENV, "S3_1_ENDPOINT": "minio:9000", "S3_1_USE_SSL": "false", "SSE_TYPE": "KMS", "SSE_KEY": KMS_ID},
    )
    _, headers = login(app_client)
    payload = app_client.get("/api/config", headers=headers).json()
    env_role = payload["roles"][0]
    assert env_role["sse_kms_key_id_set"] is True and "sse_kms_key_id" not in env_role
    assert KMS_ID not in json.dumps(payload)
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
