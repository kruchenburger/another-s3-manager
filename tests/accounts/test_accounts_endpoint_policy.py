"""Storage origins and destination decisions without network or configuration."""

import pytest

from another_s3_manager import accounts


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("http://10.0.0.1", ("http", "10.0.0.1", 80)),
        ("HTTPS://My-Host-1.Example./storage/v1/s3", ("https", "my-host-1.example", 443)),
        ("https://BÜCHER.example.:9443", ("https", "xn--bcher-kva.example", 9443)),
        ("http://[2001:0DB8::1]:9000", ("http", "2001:db8::1", 9000)),
    ],
)
def test_origin(url, expected):
    assert accounts.endpoint_origin(url) == expected


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://store.example:9443/path", "https://store.example:9443/path"),
        ("https://user:MARK@store.example:9443/path", "https://store.example:9443"),
        ("https://store.example/path?token=MARK", "https://store.example"),
        ("https://store.example#MARK", "https://store.example"),
        # An unescaped character in the password: what looks like the host isn't one.
        ("https://user:12#MARK@store.example", "<redacted>"),
        ("https://user:MARK/x@store.example", "<redacted>"),
        ("user:MARK@store.example", "<redacted>"),
        ("https://[MARK", "<redacted>"),
        (5, "<redacted>"),
    ],
)
def test_displayed_endpoint_holds_no_credential(url, expected):
    assert accounts.displayed_endpoint(url) == expected


@pytest.mark.parametrize(
    "url",
    [
        "ftp://store",
        "http:///path",
        "store:9000",
        "http://user:pass@store",
        "https://@store",
        "http://store?",
        "https://store?q=1",
        "http://store#",
        "http://store/#part",
        "https://store:",
        "http://store:65536",
        "http://store:zero",
        "https://[::1]:",
        "http://[fe80::1%25eth0]",
        "http://[::1]extra",
        "http://[::1",
        "http://a..b",
        "http://a.example..",
        "http://bad host",
        "http://host\nname",
        "http://*.example",
        "http://" + "a" * 64,
        "http://2130706433",
        "http://127.1",
        "http://0x7f.0.0.1",
        "http://0177.0.0.1",
        "http://1.2.3.0x4",
        "http://10.01.2.3",
        "http://1.2.3.256",
        "http://store.123",
        "http://store.0XFF.",
        "http://127.1.",
    ],
)
def test_refuse_noncanonical_endpoint(url):
    with pytest.raises(ValueError):
        accounts.endpoint_origin(url)


@pytest.mark.parametrize(
    ("value", "bad"),
    [
        ("http://minio:9000/", "http://minio:9000/"),
        ("https://store/path", "https://store/path"),
        ("https://store,none", "none"),
        ("http://store,", ""),
        ("bad", "bad"),
        ("https://user:private-value@store", "<redacted>"),
        ("https://store?token=private-value", "<redacted>"),
    ],
)
def test_invalid_list_entry(value, bad):
    with pytest.raises(ValueError) as caught:
        accounts.parse_endpoint_policy(value)
    assert str(caught.value) == (
        f"ASM_ALLOWED_STORAGE_ORIGINS: '{bad}' is not an origin (expected http(s)://host[:port])."
    )


@pytest.mark.parametrize(
    "entry",
    [
        "http://169.254.1.1",
        "http://[::ffff:169.254.170.2]",
        "https://[fd00:ec2::23]",
        "https://[fd20:ce::254]",
        "http://[64:ff9b::a9fe:a9fe]",
        "http://[2002:a9fe:a9fe::1]",
    ],
)
def test_forbidden_list_entry(entry):
    with pytest.raises(ValueError) as caught:
        accounts.parse_endpoint_policy("https://store," + entry)
    assert str(caught.value) == (
        f"ASM_ALLOWED_STORAGE_ORIGINS: '{entry}' is a link-local or metadata address and cannot be allowed."
    )


@pytest.mark.parametrize(
    ("target", "inherits"),
    [
        ("https://store.example", True),
        ("https://bucket.store.example:443", True),
        ("https://notstore.example", False),
        ("https://other.example", False),
        ("https://store.example:8443", False),
        ("http://store.example:443", False),
    ],
)
def test_listing_belongs_to_role_origin(target, inherits):
    policy = accounts.parse_endpoint_policy("http://minio:9000, https://STORE.example.:443")
    endpoint = accounts.endpoint_origin("https://store.example/path")
    assert policy.listed(endpoint, accounts.endpoint_origin(target)) is inherits
    assert policy.listed(accounts.endpoint_origin("http://minio:9000"))
    assert not policy.listed(accounts.endpoint_origin("https://bucket.store.example"))


@pytest.mark.parametrize(
    ("ip", "expected"),
    [
        ("169.254.0.1", "never-storage"),
        ("169.254.169.254", "never-storage"),
        ("169.254.170.2", "never-storage"),
        ("169.254.170.23", "never-storage"),
        ("fe80::1%eth0", "never-storage"),
        ("febf::1", "never-storage"),
        ("fd00:ec2::254", "never-storage"),
        ("fd00:ec2::23", "never-storage"),
        ("100.100.100.200", "never-storage"),
        ("0.0.0.0", "never-storage"),
        ("::", "never-storage"),
        ("224.0.0.1", "never-storage"),
        ("ff02::1", "never-storage"),
        ("127.0.0.1", "internal"),
        ("::1", "internal"),
        ("10.0.0.1", "internal"),
        ("172.16.0.1", "internal"),
        ("192.168.0.1", "internal"),
        ("100.64.0.1", "internal"),
        ("fc00::1", "internal"),
        ("fd00:ec2::24", "internal"),
        ("240.0.0.1", "internal"),
        ("8.8.8.8", "public"),
        ("2606:4700:4700::1111", "public"),
        # Cloud metadata over IPv6: GCP and OCI.
        ("fd20:ce::254", "never-storage"),
        ("fd00:c1::a9fe:a9fe", "never-storage"),
        ("fd20:ce::255", "internal"),
        # Deprecated site-local.
        ("fec0::1", "internal"),
        ("feff::1", "internal"),
        # NAT64 well-known prefix (RFC 6052): IPv4 in the last 32 bits.
        ("64:ff9b::a9fe:a9fe", "never-storage"),
        ("64:ff9b::6464:64c8", "never-storage"),
        ("64:ff9b::a00:1", "internal"),
        ("64:ff9b::7f00:1", "internal"),
        ("64:ff9b::808:808", "public"),
        # NAT64 local-use prefix (RFC 8215).
        ("64:ff9b:1::a9fe:a9fe", "never-storage"),
        ("64:ff9b:1::808:808", "internal"),
        # Deprecated IPv4-compatible form; :: and ::1 keep their own class above.
        ("::a9fe:a9fe", "never-storage"),
        ("::a00:1", "internal"),
        ("::808:808", "public"),
        # 6to4 (2002::/16).
        ("2002:a9fe:a9fe::1", "never-storage"),
        ("2002:a00:1::1", "internal"),
        ("2002:808:808::1", "internal"),
        # Teredo (2001::/32): server in bits 32-63, client inverted in the last 32 bits.
        ("2001:0:808:808::5601:5601", "never-storage"),
        ("2001:0:a9fe:a9fe::f7f7:f7f7", "never-storage"),
        ("2001:0:808:808::f7f7:f7f7", "internal"),
    ],
)
def test_address_classes(ip, expected):
    assert accounts.classify_address(ip) == expected
    if ":" not in ip:
        assert accounts.classify_address("::ffff:" + ip) == expected


@pytest.mark.parametrize(
    ("value", "listed", "internal_allowed"),
    [
        (None, False, True),
        ("", False, True),
        ("none", False, False),
        ("http://other", False, False),
        ("http://store", True, True),
    ],
)
def test_address_policy(value, listed, internal_allowed):
    """An upgraded installation; without a list any other one is strict."""
    policy = accounts.parse_endpoint_policy(value, compatible=True)
    assert accounts.parse_endpoint_policy(value).allows("internal", listed=listed) is (internal_allowed and bool(value))
    assert policy.listed(accounts.endpoint_origin("http://store")) is listed
    assert policy.allows("public", listed=listed)
    assert policy.allows("internal", listed=listed) is internal_allowed
    assert not policy.allows("never-storage", listed=listed)
