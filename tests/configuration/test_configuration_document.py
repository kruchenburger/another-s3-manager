"""The configuration document: strict JSON, the interchange and stored forms, legacy conversion (ASM-14)."""

import json

import pytest
from hypothesis import given
from hypothesis import strategies as st

from another_s3_manager.configuration import document
from another_s3_manager.configuration.document import DocumentError

SECRET = "s3cr3t-marker"
ENVELOPE = {"encrypted": {"format": 1, "token": "gAAAA-unreadable"}}

# Pinned: 2.0.0 stores exactly this text. A later version must keep reading it.
STORED_TEXT = (
    '{"schema_version":2,"config":{"roles":[{"name":"Archive","type":"profile","profile_name":"archive",'
    '"description":"\\u0410\\u0440\\u0445\\u0438\\u0432","allowed_buckets":["archive-files"],"allow_delete":false},'
    '{"name":"Lost","type":"credentials","access_key_id":"example-id",'
    '"secret_access_key":{"encrypted":{"format":9,"token":"not-a-token","later":[1,2.5]}}}],'
    '"mcp_oauth":{"enabled":false},"max_file_size":104857600},'
    '"protection":{"format":1,"key_check":"unreadable","endpoint_exception_tag":"v1.bad",'
    '"sse_roles":{"Gone":"v9.later","Odd":7}}}'
)


def refused(call, *args, **kwargs) -> DocumentError:
    with pytest.raises(DocumentError) as caught:
        call(*args, **kwargs)
    # Nothing of the input may hide in a chained decoder error either.
    assert caught.value.__cause__ is None and caught.value.__context__ is None
    return caught.value


def read(raw, **kwargs):
    return document.parse_json(raw, max_bytes=1000, **{"require_object": False, **kwargs})


@pytest.mark.parametrize(
    ("raw", "reason"),
    [
        ('{"a": 1, "a": 1}', "an object repeats a key"),
        ('{"x": {"a": 1, "a": 2}}', "an object repeats a key"),
        ("NaN", "NaN and Infinity are not allowed"),
        ('{"a": -Infinity}', "NaN and Infinity are not allowed"),
        ("1e999", "a number is out of range"),
        ("[-1e999]", "a number is out of range"),
        ("{} {}", "not valid JSON at line 1, column 4"),
        ('{"a":\n  s3cr3t-marker}', "not valid JSON at line 2, column 3"),
        ('"\\s3cr3t-marker"', "not valid JSON at line 1, column 2"),
        ("", "not valid JSON at line 1, column 1"),
        (b'"s3cr3t-marker \xff"', "not valid UTF-8 JSON"),
        ("9" * 999, None),
    ],
)
def test_json_is_read_strictly_and_errors_show_no_input(raw, reason):
    if reason is None:
        assert read(raw) == int(raw)
        return
    error = refused(read, raw)
    assert (error.code, error.reason) == ("CONFIG_INVALID_JSON", reason)
    assert SECRET not in str(error)


def test_an_integer_beyond_the_conversion_limit_is_a_normal_refusal():
    error = refused(document.parse_json, "9" * 5000, max_bytes=10_000, require_object=False)
    assert error.code == "CONFIG_INVALID_JSON"


@pytest.mark.parametrize("raw", ["true", "7", '"text"', "[]", "null", ' {"a": 1}\n'])
def test_a_single_value_may_be_any_json_type(raw):
    assert read(raw) == json.loads(raw)
    if "{" not in raw:
        error = refused(read, raw, require_object=True)
        assert (error.code, error.reason) == ("CONFIG_INVALID_JSON", "must be a JSON object")


def test_nesting_is_allowed_to_level_32_only():
    assert read("[" * 32 + "]" * 32) is not None
    assert read("[" * 31 + "1" + "]" * 31) is not None
    for depth in (33, 400):
        assert refused(read, "[" * depth + "]" * depth).reason == "nested deeper than 32 levels"
    deep = refused(document.parse_json, "[" * 200_000, max_bytes=1_000_000)
    assert deep.code == "CONFIG_INVALID_JSON"


def test_size_is_counted_in_utf8_bytes():
    raw = json.dumps("я" * 499, ensure_ascii=False)
    assert len(raw.encode()) == 1000 and read(raw)
    assert refused(read, raw + " ").code == "CONFIG_TOO_LARGE"
    assert refused(document.parse_interchange, b" " * (1024 * 1024 + 1)).code == "CONFIG_TOO_LARGE"
    assert refused(document.parse_stored, b" " * (4 * 1024 * 1024 + 1)).code == "CONFIG_TOO_LARGE"


# --- Stored form ---


def test_pinned_stored_text_survives_a_round_trip_byte_for_byte():
    """Unknown envelope formats and tags included: this version must not normalize what it can't read."""
    stored = document.parse_stored(STORED_TEXT)
    assert stored.config["roles"][0]["description"] == "Архив"
    assert stored.config["max_file_size"] == 104857600
    assert stored.protection.key_check == "unreadable"
    assert stored.protection.sse_roles == {"Gone": "v9.later", "Odd": 7}
    assert document.dump_stored(stored) == STORED_TEXT


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"schema_version": 3}, "CONFIG_VERSION_UNSUPPORTED"),
        ({"schema_version": 2.0}, "CONFIG_VERSION_UNSUPPORTED"),
        ({"schema_version": None}, "CONFIG_VERSION_UNSUPPORTED"),
        ({"config": []}, "CONFIG_INVALID"),
        ({"config": {}}, "CONFIG_INVALID"),
        ({"config": {"roles": {}}}, "CONFIG_INVALID"),
        ({"extra": 1}, "CONFIG_INVALID"),
        ({"protection": None}, "CONFIG_INVALID"),
        ({"protection": {"format": 1, "key_check": None, "endpoint_exception_tag": None}}, "CONFIG_INVALID"),
    ],
)
def test_a_broken_stored_structure_is_refused(change, code):
    assert refused(document.parse_stored, json.dumps({**json.loads(STORED_TEXT), **change})).code == code


@pytest.mark.parametrize(
    ("change", "code"),
    [
        ({"format": 2}, "CONFIG_VERSION_UNSUPPORTED"),
        ({"format": True}, "CONFIG_VERSION_UNSUPPORTED"),
        ({"key_check": ENVELOPE}, "CONFIG_INVALID"),
        ({"endpoint_exception_tag": 1}, "CONFIG_INVALID"),
        ({"sse_roles": []}, "CONFIG_INVALID"),
    ],
)
def test_a_broken_protection_block_is_refused(change, code):
    whole = json.loads(STORED_TEXT)
    whole["protection"].update(change)
    assert refused(document.parse_stored, json.dumps(whole)).code == code


def test_a_malformed_role_does_not_refuse_the_stored_document():
    whole = json.loads(STORED_TEXT)
    whole["config"]["roles"] += [None, {"name": 5}]
    assert len(document.parse_stored(json.dumps(whole)).config["roles"]) == 4


def test_nothing_is_stored_that_the_next_start_would_refuse():
    nested = []
    for _ in range(30):
        nested = [nested]  # 31 levels: fine alone, 33 inside config inside the stored document
    stored = document.StoredDocument({"roles": [], "x": nested})
    assert refused(document.dump_stored, stored).code == "CONFIG_INVALID_JSON"
    huge = document.StoredDocument({"roles": [], "x": "a" * (4 * 1024 * 1024)})
    assert refused(document.dump_stored, huge).code == "CONFIG_TOO_LARGE"


JSON_VALUES = st.recursive(
    st.none() | st.booleans() | st.integers() | st.floats(allow_nan=False, allow_infinity=False) | st.text(),
    lambda inner: st.lists(inner, max_size=3) | st.dictionaries(st.text(), inner, max_size=3),
    max_leaves=10,
)


@given(st.dictionaries(st.text(), JSON_VALUES, max_size=4))
def test_any_settings_survive_the_stored_form_exactly(settings):
    config = {**settings, "roles": []}
    text = document.dump_stored(document.StoredDocument(config))
    assert text.isascii()
    assert document.same_json(document.parse_stored(text).config, config)


# --- Interchange form ---


def test_interchange_reads_schema_2_as_is():
    parsed = document.parse_interchange(
        '{"schema_version": 2, "redacted": true, "roles": [{"name": "a", "allowed_buckets": []}], "max_file_size": 5}'
    )
    assert (parsed.legacy, parsed.redacted) == (False, True)
    # Schema 2 keeps "no buckets"; the form's own markers are not settings.
    assert parsed.config == {"roles": [{"name": "a", "allowed_buckets": []}], "max_file_size": 5}


def test_legacy_conversion_turns_empty_buckets_into_null_only():
    legacy = {
        "roles": [
            {"name": "empty", "allowed_buckets": [], "sse_key_from_env": True},
            {"name": "absent"},
            {"name": "null", "allowed_buckets": None},
            {"name": "some", "allowed_buckets": ["b-1"]},
        ],
        "default_role": "some",
        "data_dir": "/data",
        "is_read_only": False,
        "unknown_setting": {"kept": []},
    }
    before = json.dumps(legacy)
    parsed = document.parse_interchange(before)
    assert parsed.legacy and not parsed.redacted
    assert parsed.config == {
        "roles": [
            {"name": "empty", "allowed_buckets": None},
            {"name": "absent"},
            {"name": "null", "allowed_buckets": None},
            {"name": "some", "allowed_buckets": ["b-1"]},
        ],
        "default_role": "some",
        "unknown_setting": {"kept": []},
    }
    document.convert_legacy(legacy)
    assert json.dumps(legacy) == before, "the source is not changed"
    assert document.convert_legacy({}) == {"roles": []}


@pytest.mark.parametrize(
    ("raw", "code"),
    [
        ('{"schema_version": 1, "roles": []}', "CONFIG_VERSION_UNSUPPORTED"),
        ('{"schema_version": 3, "roles": []}', "CONFIG_VERSION_UNSUPPORTED"),
        ('{"schema_version": "2", "roles": []}', "CONFIG_VERSION_UNSUPPORTED"),
        ('{"schema_version": null, "roles": []}', "CONFIG_VERSION_UNSUPPORTED"),
        ('{"schema_version": 2}', "CONFIG_INVALID"),
        ('{"schema_version": 2, "roles": [], "redacted": "yes"}', "CONFIG_INVALID"),
        ('{"schema_version": 2, "roles": ["a"]}', "CONFIG_INVALID"),
        ('{"roles": null}', "CONFIG_INVALID"),
        ('{"schema_version": 2, "roles": [{"name": "a", "secret_access_key": 5}]}', "CONFIG_INVALID"),
        ('{"schema_version": 2, "roles": [{"name": "a", "sse_kms_key_id": {"x": 1}}]}', "CONFIG_INVALID"),
        ("[]", "CONFIG_INVALID_JSON"),
    ],
)
def test_bad_interchange_documents_are_refused(raw, code):
    assert refused(document.parse_interchange, raw).code == code


INTERNAL_SETTINGS = [
    ({"auth_runtime": {}}, "auth_runtime cannot be set"),
    ({"current_role": "a"}, "current_role cannot be set"),
    ({"data_dir": "/x"}, "data_dir cannot be set"),
    ({"generation": "4"}, "generation cannot be set"),
    ({"protection": {}}, "protection cannot be set"),
    ({"control": {}}, "control cannot be set"),
    ({"config": {}}, "config cannot be set"),
    ({"roles": [{"name": "a", "managed_by_env": True}]}, "roles[0].managed_by_env cannot be set"),
    ({"roles": [{"name": "a", "sse_approved": True}]}, "roles[0].sse_approved cannot be set"),
    ({"roles": [{"name": "a", "available": True}]}, "roles[0].available cannot be set"),
    (
        {"roles": [{"name": "a", "secret_access_key": ENVELOPE}]},
        "roles[0].secret_access_key holds an encrypted value",
    ),
    ({"auth": {"oidc": {"scopes": [ENVELOPE]}}}, "auth.oidc.scopes[0] holds an encrypted value"),
]


@pytest.mark.parametrize(("settings", "reason"), INTERNAL_SETTINGS)
def test_runtime_and_protection_data_never_come_in(settings, reason):
    raw = json.dumps({"schema_version": 2, "roles": [], **settings})
    error = refused(document.parse_interchange, raw)
    assert error.code == "CONFIG_RUNTIME_FIELD"
    assert reason in error.reason


@pytest.mark.parametrize("key", ["protection", "control", "config"])
def test_internal_data_is_refused_in_a_legacy_file_too(key):
    assert refused(document.parse_interchange, json.dumps({"roles": [], key: {}})).code == "CONFIG_RUNTIME_FIELD"


SETTINGS = {
    "roles": [
        {
            "name": "Архив",
            "type": "credentials",
            "access_key_id": "example-id",
            "secret_access_key": SECRET,
            "sse_type": "SSE-KMS",
            "sse_kms_key_id": SECRET,
            "allowed_buckets": [],
        }
    ],
    "max_file_size": 2048,
}


def test_redacted_export_has_no_secret_and_can_be_read_back():
    text = document.dump_interchange(SETTINGS, redacted=True)
    assert SECRET not in text and "secret_access_key" not in text and '"sse_kms_key_id":' not in text
    assert "Архив" in text and "example-id" in text
    parsed = document.parse_interchange(text)
    assert parsed.redacted and parsed.config["roles"][0]["allowed_buckets"] == []
    # The file says that a key ID was left out, or the role would read as one that uses the bucket's
    # default key; the settings read back do not hold that note.
    assert json.loads(text)["roles"][0]["sse_kms_key_id_set"] is True
    assert parsed.hidden_kms_roles == ("Архив",) and "sse_kms_key_id_set" not in parsed.config["roles"][0]
    document.preserve_role_secrets(parsed.config["roles"], SETTINGS["roles"])
    assert parsed.config["roles"] == SETTINGS["roles"]


@pytest.mark.parametrize("stored,marked", [(ENVELOPE, True), (["damaged"], True), ("", False), (None, False)])
def test_redacted_export_marks_a_key_id_that_is_set_whatever_is_stored(stored, marked):
    sealed = {"roles": [{"name": "a", "secret_access_key": ENVELOPE, "sse_kms_key_id": stored}]}
    text = document.dump_interchange(sealed, redacted=True)
    assert "token" not in text and "damaged" not in text
    assert json.loads(text)["roles"] == [{"name": "a", **({"sse_kms_key_id_set": True} if marked else {})}]


def test_full_export_round_trips_and_never_contains_ciphertext():
    parsed = document.parse_interchange(document.dump_interchange(SETTINGS, redacted=False))
    assert (parsed.config, parsed.legacy, parsed.redacted) == (SETTINGS, False, False)
    sealed = {"roles": [{"name": "a", "secret_access_key": ENVELOPE}]}
    assert refused(document.dump_interchange, sealed, redacted=False).code == "CONFIG_RUNTIME_FIELD"
    moved = {"roles": [{"name": "a", "description": ENVELOPE}]}
    assert refused(document.dump_interchange, moved, redacted=True).code == "CONFIG_RUNTIME_FIELD"


def test_a_file_may_not_use_the_nesting_level_the_stored_form_needs():
    """What can be read can also be stored: the stored form keeps the settings one level deeper."""

    def text(levels):
        return '{"schema_version": 2, "roles": [], "x": ' + "[" * levels + "]" * levels + "}"

    settings = document.parse_interchange(text(30)).config
    document.dump_stored(document.StoredDocument(settings))
    assert refused(document.parse_interchange, text(31)).reason == "nested deeper than 31 levels"


def test_a_lone_surrogate_is_exported_as_an_escape():
    text = document.dump_interchange({"roles": [], "x": "a\ud800b"}, redacted=False)
    assert '"a\\ud800b"' in text
    assert document.parse_interchange(text.encode("utf-8")).config["x"] == "a\ud800b"


def test_documents_with_secrets_do_not_show_them_in_a_repr():
    parsed = document.Interchange(SETTINGS)
    stored = document.StoredDocument(SETTINGS, document.Protection(key_check=SECRET, sse_roles={"a": SECRET}))
    for value in (parsed, stored, stored.protection):
        assert SECRET not in repr(value) and SECRET not in f"{value}"


# --- Roles that can't be used ---


def test_structural_problems_disable_only_the_roles_involved():
    good = {"name": "good", "type": "default"}
    sse = {"type": "s3_compatible", "sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_TEAM_A"}
    problems = document.stored_role_problems(
        [
            good,
            "text",
            {"type": "default"},
            {"name": "untyped"},
            {"name": "twin", "type": "default"},
            {"name": "twin", "type": "default"},
            {**sse, "name": "team-a"},
            {**sse, "name": "team_a"},
            {"name": "marked", "type": "default", "sse_approved": True},
            {"name": "moved", "type": "default", "access_key_id": ENVELOPE},
            {"name": "sealed", "type": "credentials", "secret_access_key": ENVELOPE},
        ]
    )
    assert problems == [
        None,
        "the role is not an object",
        "the role has no name",
        "type is missing",
        "another role has the same name",
        "another role has the same name",
        "another SSE-C role uses the same key variable",
        "another SSE-C role uses the same key variable",
        "sse_approved is not a stored field",
        "access_key_id holds an encrypted value",
        None,
    ]


def test_settings_problems_name_the_field():
    keys = {"access_key_id": "id", "secret_access_key": "secret"}
    role = {"name": "a", "type": "s3_compatible", "endpoint_url": "http://minio:9000", **keys}
    assert document.role_settings_problem(role) is None
    sse = {**role, "sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_A"}
    assert document.role_settings_problem(sse).startswith("endpoint: SSE-C sends the key")
    assert document.role_settings_problem({**role, "allowed_buckets": "all"}).startswith("allowed_buckets must be")
    https = {**sse, "endpoint_url": "https://s3.example.com"}
    assert document.role_settings_problem(https) is None
    for variable in ("JWT_SECRET_KEY", "SSE_KEY", "ASM_SSE_KEY_B"):
        problem = document.role_settings_problem({**https, "sse_customer_key_env": variable})
        assert problem.startswith("sse_customer_key_env: must be ASM_SSE_KEY_A")
    assert document.role_settings_problem({**role, "secret_access_key": ""}) == (
        "access_key_id and secret_access_key are required for s3_compatible type"
    )


# --- Environment references ---

REFERENCES = {
    "roles": [
        {"name": "a", "type": "credentials", "access_key_id": "${KEY_ID}", "secret_access_key": "${KEY}"},
        {"name": "b", "type": "default", "sse_type": "SSE-KMS", "sse_kms_key_id": "${KMS}"},
    ]
}


def test_references_are_resolved_only_as_whole_credential_values():
    config, resolved = document.resolve_references(REFERENCES, {"KEY_ID": "id", "KEY": "secret", "KMS": "kms"})
    first, second = config["roles"]
    assert (first["access_key_id"], first["secret_access_key"], second["sse_kms_key_id"]) == ("id", "secret", "kms")
    assert resolved == (("a", "access_key_id"), ("a", "secret_access_key"), ("b", "sse_kms_key_id"))
    assert REFERENCES["roles"][0]["access_key_id"] == "${KEY_ID}"
    # Anything around the name is an ordinary value, as in 1.x.
    for value in ("x${KEY}", "${KEY}x", "$KEY", "${1KEY}", "${KEY:-x}"):
        plain = {"roles": [{"name": "a", "secret_access_key": value}]}
        assert document.resolve_references(plain, {"KEY": "secret"}) == (plain, ())
        document.refuse_references(plain)


@pytest.mark.parametrize("environ", [{}, {"KEY": ""}], ids=["missing", "empty"])
def test_a_reference_without_a_value_is_refused(environ):
    config = {"roles": [{"name": "a", "secret_access_key": "${KEY}"}]}
    error = refused(document.resolve_references, config, environ)
    assert error.reason == "roles[0].secret_access_key: KEY is not set in the environment"


@pytest.mark.parametrize(
    "config,path",
    [
        ({"roles": [{"name": "a", "endpoint_url": "${URL}"}]}, "roles[0].endpoint_url"),
        ({"roles": [], "mcp_oauth": {"trusted_client_hosts": ["${HOST}"]}}, "mcp_oauth.trusted_client_hosts[0]"),
    ],
    ids=["role", "setting"],
)
def test_a_reference_anywhere_else_is_refused(config, path):
    error = refused(document.resolve_references, config, {"URL": "https://s3.example.com", "HOST": "a.example"})
    assert (error.code, error.reason) == (
        "CONFIG_INTERPOLATION_FORBIDDEN",
        f"{path} can't hold an environment reference",
    )
    assert refused(document.refuse_references, config).code == "CONFIG_INTERPOLATION_FORBIDDEN"


# --- The 1.8 form ---


def test_the_1_8_form_never_turns_no_buckets_into_all_buckets():
    roles = [{"name": "all", "type": "default"}, {"name": "some", "type": "default", "allowed_buckets": ["one"]}]
    exported = json.loads(document.dump_rollback(document.rollback_document({"roles": roles, "max_file_size": 1})))
    assert exported == {"roles": [{**roles[0], "allowed_buckets": None}, roles[1]], "max_file_size": 1}
    closed = {"roles": [*roles, {"name": "none", "type": "default", "allowed_buckets": []}]}
    assert refused(document.rollback_document, closed).reason.endswith("\nRoles: none")
    sealed = {"roles": [{"name": "a", "secret_access_key": ENVELOPE}]}
    assert refused(document.rollback_document, sealed).code == "CONFIG_RUNTIME_FIELD"
