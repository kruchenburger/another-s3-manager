"""Encrypted secrets, SSE-C approvals, the endpoint exception and key maintenance (ASM-14)."""

import json
import logging
from copy import deepcopy
from dataclasses import replace

import pytest
from cryptography.fernet import Fernet
from hypothesis import given
from hypothesis import strategies as st

from another_s3_manager.configuration import document, protection
from another_s3_manager.configuration.document import DocumentError, Protection, StoredDocument

# Test keys: bytes 0..31 and 32..63.
KEY_1 = "AAECAwQFBgcICQoLDA0ODxAREhMUFRYXGBkaGxwdHh8="
KEY_2 = "ICEiIyQlJicoKSorLC0uLzAxMjM0NTY3ODk6Ozw9Pj8="

# Pinned 2.0.0 values under KEY_1, produced outside ASM with a fixed time and IV for the tokens,
# and with the standard library's HMAC (HKDF written out) for the tags. Never regenerate them:
# they prove that a later version still reads what 2.0.0 stored.
SECRET_TOKEN = (
    "gAAAAABpM8NAAQEBAQEBAQEBAQEBAQEBASPju4EK5NcBabS_O7VetdBvaUgTtT-PZqDXlJ0j2czO-Sa4kZGfzWbpVKtQ9eBajcVHeiOE8az"
    "EPE_36BFaRKa4tqENO17YtJalorgdsnn78hRxuSeaHNHhtXkfZPZ625nhQT-vGPr48JfiNKG3p7Q="
)
KMS_TOKEN = (
    "gAAAAABpM8NAAgICAgICAgICAgICAgICAkevaKnnnFyg6otmXpwXJm74QQqqDZffXnnZldsvYKWXEQ360lm_uJWR6sW8JdcjC1Q6VAZM5UX"
    "gRa5C1GpzXxBVFJlLlojCRT97SJqF7Yq8mVhwQuWkwkbhOwYGGcy2Xuqkslfi6pz-0gRpoCk7PJ0="
)
KEY_CHECK = (
    "gAAAAABpM8NAAwMDAwMDAwMDAwMDAwMDA-tajLBOuoPafpW5W-O063pRhhxuBCC8BmctPoaaRwKuaJ_pG14NPfvMkgGNO5rFvQR_LW3AF8m"
    "t0ajP4DJX3SQ="
)
APPROVAL_TAG = "v1.I4HiCYT7EIdM2bvD05kbem0mbbwtqydvQa8_EgYdbms"
EXCEPTION_TAG = "v1.H8GAsbMLhn9SPxUv5WU0U3K8QZ5US1AnPQJ8Y8v0km0"
SECRET = "example-only"


# The same for a non-ASCII role: the tag covers `\u` escapes, not UTF-8 text.
UNICODE_ROLE = {
    "name": "Caf\u00e9 \U0001f511",
    "type": "default",
    "sse_type": "SSE-C",
    "sse_customer_key_env": "ASM_SSE_KEY_CAF___",
    "use_ssl": True,
}
UNICODE_TAG = "v1.3KLUQNeAB4uJmUZFzHpjUmNg1-QnWVFI7GEhh9WRcJU"


def envelope(token):
    return {"encrypted": {"format": 1, "token": token}}


VAULT = {
    "name": "Vault",
    "type": "s3_compatible",
    "endpoint_url": "https://s3.example.com",
    "access_key_id": "example-id",
    "secret_access_key": envelope(SECRET_TOKEN),
    "region": None,
    "sse_type": "SSE-C",
    "sse_customer_key_env": "ASM_SSE_KEY_VAULT",
    "description": "not signed",
    "allowed_buckets": ["one"],
    "allow_delete": False,
}
KEYS = {"name": "Keys", "type": "default", "sse_type": "SSE-KMS", "sse_kms_key_id": envelope(KMS_TOKEN)}
PLAIN = {"name": "Plain", "type": "profile", "profile_name": "p"}
PINNED = {
    "schema_version": 2,
    "config": {"roles": [VAULT, KEYS, PLAIN], "max_file_size": 2048},
    "protection": {
        "format": 1,
        "key_check": KEY_CHECK,
        "endpoint_exception_tag": EXCEPTION_TAG,
        "sse_roles": {"Vault": APPROVAL_TAG},
    },
}


def ring(*keys):
    return protection.read_key_ring(protection.KeySource("ASM_CONFIG_KEY", None, value=" ".join(keys)))


R1, R2 = ring(KEY_1), ring(KEY_2)
BOTH = ring(KEY_2, KEY_1)


def pinned() -> StoredDocument:
    return document.parse_stored(json.dumps(PINNED))


def with_role(stored, index, **changes):
    roles = deepcopy(stored.config["roles"])
    roles[index].update(changes)
    return replace(stored, config={**stored.config, "roles": roles})


def with_protection(stored, **changes):
    return replace(stored, protection=replace(stored.protection, **changes))


def states(stored, keys):
    return {role.name: role.unavailable for role in protection.open_document(stored, keys).roles}


def refused(call, *args, **kwargs):
    with pytest.raises(DocumentError) as caught:
        call(*args, **kwargs)
    assert SECRET not in str(caught.value) and SECRET not in repr(caught.value)
    return caught.value


ALL_USABLE = {"Vault": None, "Keys": None, "Plain": None}
CREDENTIAL, APPROVAL, INVALID = (
    "ROLE_CREDENTIAL_UNAVAILABLE",
    "ROLE_OPERATOR_APPROVAL_REQUIRED",
    "ROLE_CONFIGURATION_INVALID",
)


# --- Pinned formats ---


def test_pinned_2_0_0_document_opens():
    opened = protection.open_document(pinned(), R1)
    assert (opened.key_state, opened.endpoint_exception) == ("available", "valid")
    vault, keys, plain = opened.roles
    assert vault.role == {**VAULT, "secret_access_key": "example-only"}
    assert keys.role == {**KEYS, "sse_kms_key_id": "alias/example"}
    assert plain.role == PLAIN
    assert [role.approved for role in opened.roles] == [True, False, False]
    assert states(pinned(), R1) == ALL_USABLE


def test_pinned_tags_are_what_this_version_signs():
    unsigned = with_protection(pinned(), endpoint_exception_tag=None, sse_roles={})
    approved = protection.approve_sse_role(unsigned, "Vault", R1, endpoint="https://s3.example.com")
    assert approved.protection.sse_roles == {"Vault": APPROVAL_TAG}
    assert approved.protection.key_check == KEY_CHECK, "an existing key check is kept"
    assert protection.grant_endpoint_exception(unsigned, R1).protection.endpoint_exception_tag == EXCEPTION_TAG


def test_the_pinned_tag_of_a_non_ascii_role():
    stored = StoredDocument({"roles": [UNICODE_ROLE]}, Protection(KEY_CHECK, None, {UNICODE_ROLE["name"]: UNICODE_TAG}))
    again = document.parse_stored(document.dump_stored(stored))
    assert states(again, R1) == {UNICODE_ROLE["name"]: None}
    unsigned = with_protection(again, sse_roles={})
    approved = protection.approve_sse_role(unsigned, UNICODE_ROLE["name"], R1, endpoint="aws")
    assert approved.protection.sse_roles == {UNICODE_ROLE["name"]: UNICODE_TAG}


def test_a_written_envelope_has_the_documented_plaintext():
    stored = protection.protect_update(
        {"roles": [{"name": "Archive", "type": "credentials", "secret_access_key": "example-only"}]},
        StoredDocument({"roles": []}),
        R1,
    )
    sealed = stored.config["roles"][0]["secret_access_key"]
    assert sealed.keys() == {"encrypted"} and sealed["encrypted"].keys() == {"format", "token"}
    assert sealed["encrypted"]["format"] == 1
    plaintext = Fernet(KEY_1).decrypt(sealed["encrypted"]["token"])
    assert plaintext == b'{"v":1,"role":"Archive","field":"secret_access_key","value":"example-only"}'
    assert Fernet(KEY_1).decrypt(stored.protection.key_check) == b"asm-config-key-check-v1"


@given(name=st.text(min_size=1), secret=st.text(min_size=1), kms=st.text(min_size=1))
def test_any_name_and_secret_round_trip_through_the_stored_text(name, secret, kms):
    config = {"roles": [{"name": name, "type": "x", "secret_access_key": secret, "sse_kms_key_id": kms}]}
    stored = protection.protect_update(config, StoredDocument({"roles": []}), R1)
    again = document.parse_stored(document.dump_stored(stored))
    plain, closed = protection._open_role(again.config["roles"][0], R1)
    assert closed == ()
    assert (plain["secret_access_key"], plain["sse_kms_key_id"]) == (secret, kms)


# --- Key states and isolation ---


@pytest.mark.parametrize(
    ("change", "keys", "state"),
    [
        ({}, R1, "available"),
        ({}, BOTH, "available"),
        ({}, None, "missing"),
        ({}, R2, "mismatch"),
        ({"key_check": None}, R1, "mismatch"),
        ({"key_check": "ключ"}, R1, "mismatch"),
        ({"key_check": SECRET_TOKEN}, R1, "mismatch"),
    ],
)
def test_without_the_right_key_only_protected_roles_are_lost(change, keys, state):
    stored = with_protection(pinned(), **change)
    opened = protection.open_document(stored, keys)
    assert opened.key_state == protection.key_state(stored, keys) == state
    if state == "available":
        assert states(stored, keys) == ALL_USABLE
        return
    assert states(stored, keys) == {"Vault": CREDENTIAL, "Keys": CREDENTIAL, "Plain": None}
    assert opened.endpoint_exception == "invalid"
    assert opened.roles[0].unreadable_fields == ("secret_access_key",)
    assert opened.roles[0].role is None and not opened.roles[0].approved


def test_a_document_without_protected_values_needs_no_key():
    blank = {"name": "b", "type": "credentials", "access_key_id": "id", "secret_access_key": ""}
    stored = StoredDocument({"roles": [PLAIN, blank]})
    for keys in (None, R1):
        opened = protection.open_document(stored, keys)
        assert (opened.key_state, opened.endpoint_exception) == ("not-needed", "none")
        # A blank secret is no protected value, but no client can be built from it.
        assert [role.unavailable for role in opened.roles] == [None, INVALID]


@pytest.mark.parametrize(
    "broken",
    [
        {"type": "profile"},
        {"type": "profile", "profile_name": ""},
        {"type": "assume_role"},
        {"type": "credentials", "access_key_id": "id"},
        {"type": "s3_compatible", "endpoint_url": "https://s3.example.com"},
        {"type": "default", "endpoint_url": "s3.example.com"},
        {"type": "default", "region": 5},
        {"type": "later"},
    ],
)
def test_an_incomplete_role_is_unavailable_alone(broken):
    stored = replace(pinned(), config={"roles": [VAULT, {"name": "broken", **broken}, KEYS, PLAIN]})
    assert states(stored, R1) == {**ALL_USABLE, "broken": INVALID}


@pytest.mark.parametrize("variable", ["JWT_SECRET_KEY", "SSE_KEY", "ASM_SSE_KEY_OTHER"])
def test_a_key_variable_of_another_name_is_refused_and_not_approvable(variable):
    stored = with_role(pinned(), 0, sse_customer_key_env=variable)
    assert states(stored, R1) == {**ALL_USABLE, "Vault": INVALID}
    error = refused(protection.approve_sse_role, stored, "Vault", R1, endpoint="https://s3.example.com")
    assert error.code == INVALID and "ASM_SSE_KEY_VAULT" in error.reason


FOREIGN_ENVELOPE = protection._seal(R2, "Vault", "secret_access_key", SECRET)


@pytest.mark.parametrize(
    "sealed",
    [
        envelope(SECRET_TOKEN[:60] + ("A" if SECRET_TOKEN[60] != "A" else "B") + SECRET_TOKEN[61:]),
        envelope(SECRET_TOKEN[:-8]),
        envelope(""),
        envelope(None),
        envelope("ключ"),
        envelope(KEY_CHECK),
        envelope(KMS_TOKEN),  # moved from another role and field
        FOREIGN_ENVELOPE,
        {"encrypted": {"format": 2, "token": SECRET_TOKEN}},
        {"encrypted": {"format": True, "token": SECRET_TOKEN}},
        {"encrypted": {"token": SECRET_TOKEN}},
        {"encrypted": {"format": 1, "token": SECRET_TOKEN, "extra": 1}},
        {"encrypted": {"format": 1, "token": SECRET_TOKEN}, "extra": 1},
        {"encrypted": SECRET_TOKEN},
        "example-only",  # plaintext is never a valid stored secret
        ["x"],
    ],
)
def test_one_bad_envelope_disables_one_role(sealed):
    stored = with_role(pinned(), 0, secret_access_key=sealed)
    opened = protection.open_document(stored, R1)
    assert states(stored, R1) == {**ALL_USABLE, "Vault": CREDENTIAL}
    assert opened.roles[0].reason == "secret_access_key could not be read"


@pytest.mark.parametrize(
    "plaintext",
    [
        '{"v":1,"role":"Vault","field":"sse_kms_key_id","value":"x"}',
        '{"v":1,"role":"vault","field":"secret_access_key","value":"x"}',
        '{"v":2,"role":"Vault","field":"secret_access_key","value":"x"}',
        '{"v":true,"role":"Vault","field":"secret_access_key","value":"x"}',
        '{"v":1,"role":"Vault","field":"secret_access_key","value":5}',
        '{"v":1,"role":"Vault","field":"secret_access_key"}',
        '{"v":1,"role":"Vault","field":"secret_access_key","value":"x","more":1}',
        '{"v":1,"role":"Keys","role":"Vault","field":"secret_access_key","value":"x"}',
        "example-only",
    ],
)
def test_an_envelope_opens_only_for_its_own_role_field_and_format(plaintext):
    token = Fernet(KEY_1).encrypt(plaintext.encode()).decode()
    stored = with_role(pinned(), 0, secret_access_key=envelope(token))
    assert states(stored, R1) == {**ALL_USABLE, "Vault": CREDENTIAL}


def test_malformed_roles_leave_the_others_usable():
    stored = pinned()
    roles = [
        *stored.config["roles"],
        None,
        {"name": 5, "type": "x"},
        {"name": "Marked", "type": "x", "available": True},
    ]
    opened = protection.open_document(replace(stored, config={"roles": roles}), R1)
    assert [(role.name, role.unavailable) for role in opened.roles] == [
        ("Vault", None),
        ("Keys", None),
        ("Plain", None),
        (None, INVALID),
        (None, INVALID),
        ("Marked", INVALID),
    ]
    twins = replace(stored, config={"roles": [VAULT, KEYS, PLAIN, VAULT]})
    assert [role.unavailable for role in protection.open_document(twins, R1).roles] == [INVALID, None, None, INVALID]


# --- What an approval covers ---


@pytest.mark.parametrize(
    "change",
    [{"description": "x"}, {"allowed_buckets": []}, {"allow_delete": True}],
)
def test_editable_fields_do_not_affect_an_approval(change):
    assert states(with_role(pinned(), 0, **change), R1) == ALL_USABLE


@pytest.mark.parametrize(
    "change",
    [
        {"endpoint_url": "https://evil.example.com"},
        {"endpoint_url": "https://s3.example.com "},
        {"type": "default"},
        {"access_key_id": "other"},
        {"region": ""},
        {"use_ssl": True},
        {"a_later_field": None},
    ],
)
def test_any_other_stored_change_voids_the_approval(change):
    """Also one that means the same to the client: nothing is normalized before verification."""
    assert states(with_role(pinned(), 0, **change), R1) == {**ALL_USABLE, "Vault": APPROVAL}


def test_null_and_absent_are_different_connections():
    stored = pinned()
    del stored.config["roles"][0]["region"]
    assert states(stored, R1)["Vault"] == APPROVAL


@pytest.mark.parametrize(
    "tag", [None, "", 7, "v1.", APPROVAL_TAG + "=", "v2" + APPROVAL_TAG[2:], EXCEPTION_TAG, "v1.ключ"]
)
def test_a_wrong_tag_approves_nothing(tag):
    assert states(with_protection(pinned(), sse_roles={"Vault": tag}), R1)["Vault"] == APPROVAL
    if tag != EXCEPTION_TAG and not isinstance(tag, int) and tag is not None:
        stored = with_protection(pinned(), endpoint_exception_tag=tag)
        assert protection.open_document(stored, R1).endpoint_exception == "invalid"


def test_tags_of_one_purpose_do_not_pass_for_the_other():
    stored = with_protection(pinned(), endpoint_exception_tag=APPROVAL_TAG)
    assert protection.open_document(stored, R1).endpoint_exception == "invalid"


def test_an_unsafe_transport_disables_even_an_approved_role():
    stored = with_role(pinned(), 0, endpoint_url="http://s3.example.com")
    assert states(stored, R1) == {**ALL_USABLE, "Vault": INVALID}
    error = refused(protection.approve_sse_role, stored, "Vault", R1, endpoint="http://s3.example.com")
    assert error.code == INVALID


# --- Approving ---


def test_approval_names_one_role_and_its_exact_endpoint():
    second = {"name": "Other", "type": "default", "sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_OTHER"}
    unsigned = StoredDocument({"roles": [VAULT, KEYS, second]}, Protection(key_check=KEY_CHECK))
    for wrong in ("aws", "https://s3.example.com/", "HTTPS://s3.example.com", ""):
        assert refused(protection.approve_sse_role, unsigned, "Vault", R1, endpoint=wrong).code == INVALID
    approved = protection.approve_sse_role(unsigned, "Vault", R1, endpoint="https://s3.example.com")
    assert states(approved, R1) == {"Vault": None, "Keys": None, "Other": APPROVAL}
    assert unsigned.protection.sse_roles == {}, "the source document is not changed"


@pytest.mark.parametrize("endpoint_fields", [{}, {"endpoint_url": None}, {"endpoint_url": ""}])
def test_aws_names_a_role_without_an_endpoint(endpoint_fields):
    role = {"name": "a", "type": "default", "sse_type": "SSE-C", "sse_customer_key_env": "ASM_SSE_KEY_A"}
    stored = StoredDocument({"roles": [{**role, **endpoint_fields}]})
    assert refused(protection.approve_sse_role, stored, "a", R1, endpoint="").code == INVALID
    approved = protection.approve_sse_role(stored, "a", R1, endpoint="aws")
    assert states(approved, R1) == {"a": None}
    assert protection.key_state(approved, R1) == "available", "the first protected value brings a key check"
    literal = StoredDocument({"roles": [{**role, "endpoint_url": "aws"}]})
    assert refused(protection.approve_sse_role, literal, "a", R1, endpoint="aws").code == INVALID


def test_approval_refuses_what_cannot_be_verified():
    stored = with_protection(pinned(), sse_roles={})

    def code(source, name, keys=R1):
        return refused(protection.approve_sse_role, source, name, keys, endpoint="https://s3.example.com").code

    assert code(stored, "Missing") == "CONFIG_INVALID"
    assert code(stored, "Keys") == INVALID
    assert code(stored, "Vault", R2) == code(stored, "Vault", None) == "CONFIG_KEY_UNAVAILABLE"
    assert code(with_role(stored, 0, secret_access_key=FOREIGN_ENVELOPE), "Vault") == CREDENTIAL
    assert code(replace(stored, config={"roles": [VAULT, VAULT]}), "Vault") == INVALID


# --- Storing an update ---


def test_unchanged_secrets_need_no_key_and_keep_their_bytes():
    stored = pinned()
    config = {**deepcopy(stored.config), "max_file_size": 4096}
    for keys in (None, R2, R1):
        saved = protection.protect_update(config, stored, keys)
        text = document.dump_stored(saved)
        assert SECRET_TOKEN in text and KMS_TOKEN in text
        assert saved.config["max_file_size"] == 4096
        assert states(saved, R1) == ALL_USABLE
        assert saved.protection.endpoint_exception_tag == EXCEPTION_TAG


def test_a_new_secret_needs_the_matching_key():
    config = deepcopy(pinned().config)
    assert not protection.needs_key(config, pinned())
    config["roles"][1]["sse_kms_key_id"] = "alias/new"
    assert protection.needs_key(config, pinned())
    for keys in (None, R2):
        assert refused(protection.protect_update, config, pinned(), keys).code == "CONFIG_KEY_UNAVAILABLE"
    saved = protection.protect_update(config, pinned(), R1)
    assert saved.config["roles"][0] == VAULT, "the other envelope is untouched"
    assert protection.open_document(saved, R1).roles[1].role["sse_kms_key_id"] == "alias/new"
    assert saved.protection.key_check == KEY_CHECK


def test_a_secret_sent_again_unchanged_keeps_its_envelope_and_approval():
    """Applying a full export back changes nothing."""
    stored = pinned()
    config = {**stored.config, "roles": [role.role for role in protection.open_document(stored, R1).roles]}
    assert document.dump_stored(protection.protect_update(config, stored, R1)) == document.dump_stored(stored)


@pytest.mark.parametrize("damaged", [["x"], [], {}, {"a": 1}, 0, 7, False, "alias/never-encrypted", envelope("lost")])
@pytest.mark.parametrize("keys", [None, R1])
def test_a_damaged_secret_survives_an_unrelated_redacted_update(damaged, keys):
    """Dropping it would silently select the bucket's default key."""
    stored = document.parse_stored(document.dump_stored(with_role(pinned(), 1, sse_kms_key_id=damaged)))
    assert states(stored, R1) == {**ALL_USABLE, "Keys": CREDENTIAL}
    sent = document.parse_interchange(document.dump_interchange(stored.config, redacted=True)).config
    sent["max_file_size"] = 4096
    document.preserve_role_secrets(sent["roles"], stored.config["roles"])
    saved = document.parse_stored(document.dump_stored(protection.protect_update(sent, stored, keys)))
    assert saved.config["max_file_size"] == 4096
    assert document.same_json(saved.config["roles"][1]["sse_kms_key_id"], damaged)
    assert states(saved, R1) == {**ALL_USABLE, "Keys": CREDENTIAL}


def test_a_damaged_secret_can_be_replaced():
    stored = with_role(pinned(), 1, sse_kms_key_id=["x"])
    config = deepcopy(stored.config)
    config["roles"][1]["sse_kms_key_id"] = "alias/new"
    assert states(protection.protect_update(config, stored, R1), R1) == ALL_USABLE


def test_an_envelope_that_is_not_the_stored_one_is_refused():
    config = deepcopy(pinned().config)
    config["roles"][2]["secret_access_key"] = envelope(SECRET_TOKEN)
    assert refused(protection.protect_update, config, pinned(), R1).code == "CONFIG_RUNTIME_FIELD"
    renamed = deepcopy(pinned().config)
    renamed["roles"][0]["name"] = "Vault2"
    assert refused(protection.protect_update, renamed, pinned(), R1).code == "CONFIG_RUNTIME_FIELD"


def web_save(stored, keys, change):
    """The steps of a browser save: secrets and an empty key ID are not sent back."""
    opened = protection.open_document(stored, keys)
    candidate = document.parse_interchange(document.dump_interchange(stored.config, redacted=True)).config
    change(candidate)
    document.preserve_role_secrets(candidate["roles"], stored.config["roles"])
    document.enforce_web_authority(candidate, stored.config, protection.web_locked_roles(stored, opened))
    return protection.protect_update(candidate, stored, keys)


def approved_with_null_key_id() -> StoredDocument:
    stored = with_protection(with_role(pinned(), 0, sse_kms_key_id=None), sse_roles={})
    return protection.approve_sse_role(stored, "Vault", R1, endpoint="https://s3.example.com")


@pytest.mark.parametrize("keys", [R1, None, R2])
@pytest.mark.parametrize(
    "change",
    [
        lambda config: config.update(max_file_size=4096),
        lambda config: config["roles"][0].update(description="new"),
        lambda config: config["roles"][0].pop("region"),
    ],
)
def test_a_web_save_keeps_an_approval_also_during_a_key_outage(keys, change):
    stored = approved_with_null_key_id()
    saved = web_save(stored, keys, change)
    assert saved.protection.sse_roles == stored.protection.sse_roles
    assert states(saved, R1) == ALL_USABLE


@pytest.mark.parametrize("keys", [R1, None, R2])
def test_a_web_save_cannot_change_an_approved_connection_during_a_key_outage(keys):
    def move(config):
        config["roles"][0]["endpoint_url"] = "https://evil.example.com"

    assert refused(web_save, approved_with_null_key_id(), keys, move).code == "CONFIG_OPERATOR_ONLY"


def test_web_locked_roles_are_the_approved_or_unverifiable_ones():
    def locked(stored, keys):
        return protection.web_locked_roles(stored, protection.open_document(stored, keys))

    tagged = with_protection(pinned(), sse_roles={"Vault": "v1.bad", "Plain": "v1.bad", "Gone": "v1.bad"})
    assert locked(pinned(), R1) == locked(pinned(), None) == locked(tagged, R2) == {"Vault"}
    assert locked(tagged, R1) == set(), "with the key, an invalid tag approves and locks nothing"


def approval_after(change, source=None):
    source = source or pinned()
    config = deepcopy(source.config)
    change(config["roles"])
    saved = protection.protect_update(config, source, R1)
    return saved.protection.sse_roles.get("Vault")


@pytest.mark.parametrize(
    ("change", "kept"),
    [
        (lambda roles: None, True),
        (lambda roles: roles[0].update(description="x", allowed_buckets=None, allow_delete=True), True),
        (lambda roles: roles.reverse(), True),
        (lambda roles: roles[2].update(profile_name="other"), True),
        (lambda roles: roles[0].update(endpoint_url="https://other.example.com"), False),
        (lambda roles: roles[0].update(secret_access_key="replaced"), False),
        (lambda roles: roles[0].update(region=""), False),
        (lambda roles: roles[0].pop("region"), False),
        (lambda roles: roles[0].update(sse_type="SSE-S3"), False),
        (lambda roles: roles.pop(0), False),
    ],
)
def test_an_approval_survives_only_an_unchanged_connection(change, kept):
    assert approval_after(change) == (APPROVAL_TAG if kept else None)


def test_saving_never_repairs_or_creates_an_approval():
    invalid = with_protection(pinned(), sse_roles={"Vault": "v1.bad"})
    assert approval_after(lambda roles: None, invalid) == "v1.bad"
    unapproved = with_protection(pinned(), sse_roles={})
    assert approval_after(lambda roles: None, unapproved) is None
    # Changed away and back: the approval was dropped by the first save.
    changed = deepcopy(pinned().config)
    changed["roles"][0]["endpoint_url"] = "https://other.example.com"
    saved = protection.protect_update(changed, pinned(), R1)
    back = protection.protect_update(pinned().config, saved, R1)
    assert states(back, R1)["Vault"] == APPROVAL


def test_a_recreated_name_is_unapproved():
    deleted = protection.protect_update({"roles": [PLAIN]}, pinned(), R1)
    recreated = {"roles": [{**VAULT, "secret_access_key": SECRET}, PLAIN]}
    assert states(protection.protect_update(recreated, deleted, R1), R1) == {"Vault": APPROVAL, "Plain": None}


def test_the_endpoint_exception_is_granted_kept_and_removed():
    granted = protection.grant_endpoint_exception(StoredDocument({"roles": []}), R1)
    assert protection.open_document(granted, R1).endpoint_exception == "valid"
    assert protection.key_state(granted, None) == "missing"
    kept = protection.protect_update({"roles": [PLAIN]}, granted, None)
    assert protection.open_document(kept, R1).endpoint_exception == "valid"
    removed = protection.remove_endpoint_exception(kept)
    assert protection.open_document(removed, R1).endpoint_exception == "none"
    assert protection.key_state(removed, None) == "not-needed"


def test_the_key_check_goes_with_the_last_protected_value():
    """Nothing is left to protect, so the old key may be gone for good."""
    empty = StoredDocument({"roles": []})
    role = {"name": "a", "type": "credentials", "access_key_id": "id", "secret_access_key": "first"}
    stored = protection.protect_update({"roles": [role]}, empty, R1)
    deleted = protection.protect_update({"roles": [PLAIN]}, stored, None)
    assert deleted.protection.key_check is None
    assert protection.key_state(deleted, None) == "not-needed"
    again = protection.protect_update({"roles": [role]}, deleted, R2)
    assert protection.key_state(again, R2) == "available" and states(again, R2) == {"a": None}
    # Any remaining approval, tag or secret still needs it.
    for change in ({"sse_roles": {}}, {"endpoint_exception_tag": None}):
        kept = protection.protect_update(pinned().config, with_protection(pinned(), **change), None)
        assert kept.protection.key_check == KEY_CHECK
    tag_only = protection.protect_update({"roles": [PLAIN]}, pinned(), None)
    assert tag_only.protection.key_check == KEY_CHECK


# --- Rekey ---


def test_rekey_moves_everything_to_the_first_key():
    stored = pinned()
    source = document.dump_stored(stored)
    done = protection.rekey(stored, BOTH)
    assert document.dump_stored(stored) == source, "the source document is not changed"
    assert (done.unreadable, done.approvals, done.endpoint_exception) == ((), (), False)
    for keys in (R2, BOTH):
        assert states(done.document, keys) == ALL_USABLE
        assert protection.open_document(done.document, keys).endpoint_exception == "valid"
    assert protection.key_state(done.document, R1) == "mismatch"
    text = document.dump_stored(done.document)
    assert not any(old in text for old in (SECRET_TOKEN, KMS_TOKEN, KEY_CHECK, APPROVAL_TAG, EXCEPTION_TAG))
    assert protection.open_document(done.document, R2).roles[0].role == {**VAULT, "secret_access_key": SECRET}


def test_rekey_keeps_and_reports_what_does_not_verify():
    lost = envelope("lost")
    stored = with_protection(
        with_role(pinned(), 1, sse_kms_key_id=lost),
        sse_roles={"Vault": "v1.bad", "Orphan": "v1.old"},
        endpoint_exception_tag="v1.bad",
    )
    done = protection.rekey(stored, BOTH)
    assert done.unreadable == (("Keys", "sse_kms_key_id"),)
    assert done.approvals == ("Vault", "Orphan")
    assert done.endpoint_exception is True
    assert done.document.config["roles"][1]["sse_kms_key_id"] == lost
    assert states(done.document, R2) == {"Vault": APPROVAL, "Keys": CREDENTIAL, "Plain": None}
    assert done.document.protection.endpoint_exception_tag == "v1.bad"


def test_rekey_reaches_the_readable_secret_of_a_disabled_role():
    """A duplicate name disables both roles, but the old key may be removed right after."""
    twin = {**VAULT, "secret_access_key": envelope("lost")}
    done = protection.rekey(replace(pinned(), config={"roles": [VAULT, twin]}), BOTH)
    first, second = done.document.config["roles"]
    assert protection._open(R2, "Vault", "secret_access_key", first["secret_access_key"]) == SECRET
    assert second["secret_access_key"] == envelope("lost")
    assert done.unreadable == (("Vault", "secret_access_key"),)


def test_rekey_needs_the_old_key():
    for keys in (None, R2):
        assert refused(protection.rekey, pinned(), keys).code == "CONFIG_KEY_UNAVAILABLE"
    empty = StoredDocument({"roles": [PLAIN]})
    assert protection.rekey(empty, R1).document is empty


# --- Recovery ---


def test_recovery_keeps_unreadable_envelopes_and_drops_every_tag():
    stored = pinned()
    source = document.dump_stored(stored)
    done = protection.recover(stored, R2)
    assert document.dump_stored(stored) == source, "the source document is not changed"
    assert done.unreadable == (("Vault", "secret_access_key"), ("Keys", "sse_kms_key_id"))
    assert (done.approvals, done.endpoint_exception) == (("Vault",), True)
    assert done.document.config == PINNED["config"], "byte-for-byte envelopes, names and settings"
    assert done.document.protection.sse_roles == {}
    assert done.document.protection.endpoint_exception_tag is None
    assert protection.key_state(done.document, R2) == "available"
    # An absent key ID would silently mean the bucket's default key: the role must stay off.
    assert states(done.document, R2) == {"Vault": CREDENTIAL, "Keys": CREDENTIAL, "Plain": None}


def test_after_recovery_an_administrator_replaces_or_clears_each_field():
    recovered = protection.recover(pinned(), R2).document
    sent = [{**VAULT, "secret_access_key": "entered-again"}, {**KEYS, "sse_kms_key_id_clear": True}, PLAIN]
    sent[1].pop("sse_kms_key_id")
    roles = deepcopy(sent)
    document.preserve_role_secrets(roles, recovered.config["roles"])
    saved = protection.protect_update({"roles": roles}, recovered, R2)
    assert states(saved, R2) == {"Vault": APPROVAL, "Keys": None, "Plain": None}
    approved = protection.approve_sse_role(saved, "Vault", R2, endpoint="https://s3.example.com")
    assert states(approved, R2) == ALL_USABLE


def test_recovery_keeps_secrets_that_are_still_readable():
    stored = with_protection(with_role(pinned(), 1, sse_kms_key_id=envelope("lost")), key_check=None)
    assert protection.key_state(stored, R1) == "mismatch"
    done = protection.recover(stored, R1)
    assert done.unreadable == (("Keys", "sse_kms_key_id"),)
    assert states(done.document, R1) == {"Vault": APPROVAL, "Keys": CREDENTIAL, "Plain": None}


def test_recovery_is_refused_while_nothing_is_lost():
    assert refused(protection.recover, pinned(), BOTH).code == "CONFIG_INVALID"
    assert refused(protection.recover, StoredDocument({"roles": []}), R1).code == "CONFIG_INVALID"
    assert refused(protection.recover, pinned(), None).code == "CONFIG_KEY_UNAVAILABLE"


# --- Secrets stay out of sight ---


def test_secrets_never_reach_a_repr_a_log_or_an_assertion(caplog):
    caplog.set_level(logging.DEBUG)
    opened = protection.open_document(pinned(), R1)
    done = protection.rekey(pinned(), BOTH)
    assert opened.roles[0].role["secret_access_key"] == SECRET, "the marker is really there"
    for value in (opened, opened.roles[0], done, done.document, pinned(), R1):
        for text in (repr(value), str(value)):
            assert not any(secret in text for secret in (SECRET, "alias/example", KEY_1, KEY_2, "gAAAA", "v1."))
    # Compared by identity, so a failed comparison has no field-by-field report to print.
    assert opened.roles[0] != protection.open_document(pinned(), R1).roles[0]
    assert R1 != ring(KEY_1)
    assert caplog.text == ""


def test_a_refused_secret_is_not_quoted():
    for value in (["example-only"], 5):
        config = {"roles": [{"name": "a", "type": "x", "secret_access_key": value}]}
        error = refused(protection.protect_update, config, StoredDocument({"roles": []}), R1)
        assert (error.code, error.reason) == ("CONFIG_INVALID", "roles[0].secret_access_key must be a string")
