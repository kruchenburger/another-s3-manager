"""Exercise the installed SDK against loopback only, including real socket reuse."""

import io
import socket
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from queue import Queue
from types import SimpleNamespace
from unittest.mock import Mock
from urllib.parse import urlsplit

import pytest
import urllib3
from boto3.s3.transfer import TransferConfig
from botocore.exceptions import HTTPClientError
from botocore.httpsession import URLLib3Session

from another_s3_manager import config, errors, net, s3_client, storage_service

NEVER = "Role 'store': the storage endpoint resolves to a link-local or cloud metadata address, which ASM does not connect to."
PRIVATE = "Role 'store': the storage endpoint resolves to a private or loopback address that the operator has not allowed (ASM_ALLOWED_STORAGE_ORIGINS)."
PROXY = "Role 'store': requests to this endpoint go through a proxy, so ASM cannot check where they arrive. An operator can allow the endpoint with ASM_ALLOWED_STORAGE_ORIGINS."
BLOCKED = "169.254.169.254"
USER = {"username": "alice", "is_admin": True}


@pytest.fixture
def store(monkeypatch):
    for name in ("HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY", "NO_PROXY"):
        for key in (name, name.lower()):
            monkeypatch.delenv(key, raising=False)
    monkeypatch.setenv("NO_PROXY", "*")
    monkeypatch.setenv("AWS_EC2_METADATA_DISABLED", "true")
    monkeypatch.setenv("AWS_RETRY_MODE", "legacy")
    state = SimpleNamespace(peer="8.8.8.8", lookups=[], first_bytes=Queue(), requests=[], close=False, deny_list=False)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def handle(self):
            # Record EOF even when no HTTP request line or TLS handshake arrived.
            self.connection.settimeout(4)
            first = self.connection.recv(1, socket.MSG_PEEK)
            state.first_bytes.put(first)
            if first and first != b"\x16":
                super().handle()

        def do_GET(self):  # noqa: N802
            state.requests.append((self.command, self.headers["Host"]))
            if state.deny_list:
                self.send_response(403)
                body = b"<Error><Code>AccessDenied</Code></Error>"
            else:
                self.send_response(200)
                body = b"<ListAllMyBucketsResult><Buckets/></ListAllMyBucketsResult>"
            if state.close:
                self.send_header("Connection", "close")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args):
            pass

    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_port
    state.url = f"http://store.test:{port}"
    state.role = {
        "type": "s3_compatible",
        "name": "store",
        "endpoint_url": state.url,
        "access_key_id": "test",
        "secret_access_key": "test",
        "addressing_style": "path",
        "region": "us-east-1",
    }
    monkeypatch.setattr(config, "load_config", lambda **kwargs: {"roles": [state.role]})
    monkeypatch.setattr(config, "current_config", lambda: {"roles": [state.role]})
    original_connect = socket.socket.connect
    original_peer = socket.socket.getpeername
    peers = {}

    def local_dns(host, requested_port, *args, **kwargs):
        assert requested_port == port, "only the fixture server may be contacted"
        state.lookups.append(host)
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (state.peer, port))]

    def local_connect(sock, address):
        # Pin the scripted DNS answer to this socket, but send TCP only to the fixture.
        assert address[1] == port
        peers[sock] = address
        return original_connect(sock, ("127.0.0.1", port))

    def scripted_peer(sock):
        return peers[sock] if sock in peers else original_peer(sock)

    monkeypatch.setattr(socket, "getaddrinfo", local_dns)
    monkeypatch.setattr(socket.socket, "connect", local_connect)
    monkeypatch.setattr(socket.socket, "getpeername", scripted_peer)
    thread = threading.Thread(target=server.serve_forever, args=(0.01,), daemon=True)
    thread.start()
    try:
        yield state
    finally:
        for client in s3_client._s3_clients_cache.values():
            client.close()
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)


def client_for(store):
    return s3_client._create_s3_client_from_role(store.role)


def assert_denied(error, message=NEVER):
    typed = errors.classify_boto_error(error)
    assert isinstance(typed, errors.S3EndpointNotAllowedError)
    assert not isinstance(typed, errors.S3AccessDeniedError)
    assert (typed.code, typed.http_status, str(typed)) == ("ENDPOINT_NOT_ALLOWED", 403, message)
    assert errors.classify_boto_error(typed) is typed


@pytest.mark.parametrize("host", [BLOCKED, "[fd00:ec2::254]", "metadata", "metadata.google.internal."])
@pytest.mark.parametrize("use_proxy", [False, True])
def test_before_send_blocks_known_hosts_without_dns(store, monkeypatch, host, use_proxy):
    if use_proxy:
        monkeypatch.setenv("HTTP_PROXY", store.url)
        monkeypatch.setenv("NO_PROXY", "")
    store.role["endpoint_url"] = store.url.replace("store.test", host)
    with pytest.raises(errors.S3OperationError) as caught:
        s3_client.get_s3_client("store")
    assert_denied(caught.value)
    assert not store.lookups and store.first_bytes.empty()


def test_strict_literal_before_send_even_for_read_only_file_role(store, monkeypatch):
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "none")
    monkeypatch.setattr(config, "is_config_writable", lambda: False)
    store.role.update(endpoint_url=store.url.replace("store.test", "127.0.0.1"), managed_by_env=True)
    with pytest.raises(errors.S3EndpointNotAllowedError) as caught:
        client_for(store).list_buckets()
    assert_denied(caught.value, PRIVATE)
    assert not store.lookups


@pytest.mark.parametrize(
    "operation", ["get", "range", "put", "multipart", "list", "head", "copy", "delete", "probe", "tls"]
)
def test_blocked_peer_receives_no_bytes(store, operation, caplog):
    store.peer = BLOCKED
    if operation == "tls":
        store.role["endpoint_url"] = store.url.replace("http:", "https:")
    if operation == "probe":
        with pytest.raises(errors.S3OperationError) as caught:
            s3_client.get_s3_client("store")
        assert not s3_client._s3_clients_cache
    else:
        client = client_for(store)
        obj = {"Bucket": "bucket", "Key": "key"}
        calls = {
            "get": lambda: client.get_object(**obj),
            "range": lambda: client.get_object(**obj, Range="bytes=0-9"),
            "put": lambda: client.put_object(**obj, Body=b"private"),
            "multipart": lambda: client.upload_fileobj(
                io.BytesIO(b"private"), **obj, Config=TransferConfig(multipart_threshold=1, use_threads=False)
            ),
            "list": lambda: client.list_objects_v2(Bucket="bucket"),
            "head": lambda: client.head_object(**obj),
            "copy": lambda: client.copy_object(**obj, CopySource="bucket/original"),
            "delete": lambda: client.delete_object(**obj),
            "tls": client.list_buckets,
        }
        with pytest.raises(HTTPClientError) as caught:
            calls[operation]()
        assert errors.classify_boto_error(caught.value) is caught.value.kwargs["error"]
    assert_denied(caught.value)
    assert store.lookups == ["store.test"]
    assert store.first_bytes.get(timeout=2) == b""
    assert not store.requests
    assert "never-storage" in caplog.text and "store.test" in caplog.text


@pytest.mark.parametrize("reuse", [False, True])
def test_rebinding_rechecks_only_when_connecting(store, reuse):
    store.close = not reuse
    client = s3_client.get_s3_client("store")
    assert store.first_bytes.get(timeout=2) == b"G"
    store.peer = BLOCKED
    if reuse:
        store.close = True
        assert client.list_buckets()["Buckets"] == []
        assert store.lookups == ["store.test"]
        assert len(store.requests) == 2
    with pytest.raises(HTTPClientError) as caught:
        client.list_buckets()
    assert_denied(caught.value)
    assert store.first_bytes.get(timeout=2) == b""
    assert store.lookups == ["store.test", "store.test"]
    assert len(store.requests) == (2 if reuse else 1)


@pytest.mark.parametrize("mode, allowed", [("", True), ("none", False), ("listed", True)])
def test_private_peer_and_virtual_host(store, monkeypatch, mode, allowed):
    store.peer = "::ffff:10.1.2.3"
    store.role["addressing_style"] = "virtual"
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", store.url if mode == "listed" else mode)
    client = client_for(store)
    if allowed:
        client.list_objects_v2(Bucket="bucket")
        assert store.lookups == ["bucket.store.test"]
    else:
        with pytest.raises(HTTPClientError) as caught:
            client.list_objects_v2(Bucket="bucket")
        assert_denied(caught.value, PRIVATE)
        assert store.first_bytes.get(timeout=2) == b""
    client.close()


def test_other_host_does_not_inherit_listing(store, monkeypatch):
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", store.url)
    store.peer = "127.0.0.1"
    client = client_for(store)

    def redirect(request, **kwargs):
        request.url = request.url.replace("store.test", "other.test")

    client.meta.events.register_first("before-send.s3.ListBuckets", redirect)
    with pytest.raises(HTTPClientError) as caught:
        client.list_buckets()
    assert_denied(caught.value, PRIVATE)
    assert store.lookups == ["other.test"]


@pytest.mark.parametrize("env_role", [False, True])
def test_exempt_roles_have_no_guard(store, monkeypatch, env_role):
    if env_role:
        monkeypatch.setattr(config, "env_role_names", lambda: frozenset({"store"}))
        store.role["endpoint_url"] = store.url.replace("store.test", "metadata")
    else:
        store.role["type"] = "credentials"
        del store.role["endpoint_url"]
        monkeypatch.setenv("AWS_ENDPOINT_URL", store.url.replace("store.test", "metadata"))
    store.peer = BLOCKED
    client = client_for(store)
    assert "_asm_endpoint_guard" not in vars(client)
    assert client.list_buckets()["Buckets"] == []
    assert store.lookups == ["metadata"]
    client.close()


@pytest.mark.parametrize("broken", ["session", "manager"])
def test_sdk_installation_fails_closed(store, monkeypatch, broken):
    original = URLLib3Session.__init__

    def changed(session, *args, **kwargs):
        original(session, *args, **kwargs)
        if broken == "session":
            del session._pool_classes_by_scheme
        else:
            del session._manager.pool_classes_by_scheme

    monkeypatch.setattr(URLLib3Session, "__init__", changed)
    with pytest.raises(errors.S3ConfigError) as caught:
        s3_client.get_s3_client("store")
    assert str(caught.value) == "Storage endpoint protection is not available with this SDK version."
    assert not store.lookups and not s3_client._s3_clients_cache


@pytest.mark.parametrize("ignored", ["direct", "proxy"])
def test_sdk_ignoring_pool_mapping_fails_closed(store, monkeypatch, ignored):
    # Model a botocore whose managers keep the mapping attribute but never consult it.
    if ignored == "direct":
        monkeypatch.setattr(
            URLLib3Session, "_get_connection_manager", lambda self, url, proxy_url=None: urllib3.PoolManager()
        )
    else:
        monkeypatch.setenv("HTTP_PROXY", store.url.replace("store.test", "proxy.test"))
        monkeypatch.setenv("NO_PROXY", "")
        original = URLLib3Session._get_connection_manager

        def proxy_without_mapping(self, url, proxy_url=None):
            return urllib3.proxy_from_url(proxy_url) if proxy_url else original(self, url)

        monkeypatch.setattr(URLLib3Session, "_get_connection_manager", proxy_without_mapping)
    with pytest.raises(errors.S3ConfigError) as caught:
        s3_client.get_s3_client("store")
    assert caught.value.code == "EndpointProtectionUnavailable"
    assert str(caught.value) == "Storage endpoint protection is not available with this SDK version."
    assert not store.lookups and store.first_bytes.empty() and not s3_client._s3_clients_cache


@pytest.mark.parametrize("scheme", ["http", "https"])
@pytest.mark.parametrize("proxied", [False, True])
def test_installation_proves_guarded_pools(store, monkeypatch, scheme, proxied):
    if proxied:
        monkeypatch.setenv("HTTP_PROXY" if scheme == "http" else "HTTPS_PROXY", store.url)
        monkeypatch.setenv("NO_PROXY", "")
    store.role["endpoint_url"] = store.url.replace("http:", f"{scheme}:")
    client = client_for(store)
    session = client._endpoint.http_session
    assert bool(session._proxy_managers) is proxied
    managers = [session._manager, *session._proxy_managers.values()]
    for manager in managers:
        pool = manager.connection_from_url(store.role["endpoint_url"])
        assert pool.ConnectionCls is session._pool_classes_by_scheme[pool.scheme].ConnectionCls
        assert pool.ConnectionCls.__name__.startswith("Guarded")
    assert not store.lookups and store.first_bytes.empty()
    client.close()


@pytest.mark.parametrize(
    "peer, setting, message",
    [
        ("64:ff9b::a9fe:a9fe", "", NEVER),
        ("64:ff9b:1::a9fe:a9fe", "", NEVER),
        ("::a9fe:a9fe", "", NEVER),
        ("2002:a9fe:a9fe::1", "", NEVER),
        ("2001:0:808:808::5601:5601", "", NEVER),
        ("2001:0:a9fe:a9fe::f7f7:f7f7", "", NEVER),
        ("fd20:ce::254", "", NEVER),
        ("fd00:c1::a9fe:a9fe", "", NEVER),
        ("fec0::1", "none", PRIVATE),
        ("64:ff9b::a00:1", "none", PRIVATE),
        ("2002:a00:1::1", "none", PRIVATE),
    ],
)
def test_ipv6_forms_of_blocked_peers(store, monkeypatch, peer, setting, message, caplog):
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", setting)
    store.peer = peer
    with pytest.raises(HTTPClientError) as caught:
        client_for(store).list_buckets()
    assert_denied(caught.value, message)
    assert store.first_bytes.get(timeout=2) == b""
    assert not store.requests
    assert f"address={peer} " in caplog.text


def test_invalid_target_in_before_send_is_logged(store, caplog):
    client = client_for(store)

    def corrupt(request, **kwargs):
        request.url = request.url.replace("store.test", "user@store.test") + "?X-Amz-Signature=private"

    client.meta.events.register_first("before-send.s3.ListBuckets", corrupt)
    with pytest.raises(errors.S3EndpointNotAllowedError) as caught:
        client.list_buckets()
    assert str(caught.value).startswith("Role 'store': endpoint_url must be")
    assert not store.lookups and store.first_bytes.empty()
    records = [record for record in caplog.records if record.name == s3_client.__name__]
    assert [(record.levelname, record.getMessage()) for record in records] == [
        ("WARNING", "Storage endpoint refused: role=store class=invalid")
    ]
    client.close()


def test_invalid_target_in_socket_check_is_logged_and_closed(store, caplog):
    guard = client_for(store)._asm_endpoint_guard
    sock = Mock()
    conn = SimpleNamespace(proxy=None, host="bad host", port=80)
    with pytest.raises(errors.S3EndpointNotAllowedError):
        guard.check_socket(conn, sock, "http")
    sock.close.assert_called_once_with()
    sock.getpeername.assert_not_called()
    records = [record for record in caplog.records if record.name == s3_client.__name__]
    assert [(record.levelname, record.getMessage()) for record in records] == [
        ("WARNING", "Storage endpoint refused: role=store class=invalid")
    ]


def test_head_fallback_stops_on_first_policy_error(store, monkeypatch):
    store.role["allowed_buckets"] = ["first", "second", "third"]
    store.deny_list = True
    store.close = True
    client = client_for(store)
    monkeypatch.setattr(s3_client, "_create_s3_client_from_role", lambda role: client)
    original = client.head_bucket
    heads = []

    def head(Bucket):  # noqa: N803
        heads.append(Bucket)
        if Bucket == "first":
            store.peer = BLOCKED
            return original(Bucket=Bucket)
        raise errors.S3NotFoundError("NoSuchBucket", Bucket)

    monkeypatch.setattr(client, "head_bucket", head)
    with pytest.raises(errors.S3OperationError) as caught:
        s3_client.get_s3_client("store")
    assert_denied(caught.value)
    assert heads == ["first"] and not s3_client._s3_clients_cache
    assert store.first_bytes.get(timeout=2) == b"G"
    assert store.first_bytes.get(timeout=2) == b""


@pytest.mark.parametrize("wrapped", [True, False])
def test_move_refused_after_copy(store, monkeypatch, wrapped):
    failure = errors.S3EndpointNotAllowedError(NEVER)
    monkeypatch.setattr(s3_client, "require_current_destructive", lambda *args: {"roles": [store.role]})
    monkeypatch.setattr(s3_client, "_head_move_source", lambda *args: {"ETag": "original"})
    copy = Mock(return_value=None)
    monkeypatch.setattr(s3_client, "_copy_object", copy)
    monkeypatch.setattr(
        s3_client, "_delete_exact_key", Mock(side_effect=HTTPClientError(error=failure) if wrapped else failure)
    )
    result = storage_service.move_object_for_role("store", "bucket", "old", "bucket", "new", USER)
    copy.assert_called_once()
    assert result == {
        "ok": True,
        "copied": True,
        "moved": False,
        "source_kept_reason": "ENDPOINT_NOT_ALLOWED",
        "message": f"Copied, source kept. {NEVER}",
    }


@pytest.mark.parametrize("warm", [False, True])
@pytest.mark.parametrize("style, host", [("virtual", "bucket.store.test"), ("path", "store.test")])
def test_presign_checks_all_answers_of_returned_host(store, monkeypatch, warm, style, host, caplog):
    store.role["addressing_style"] = style
    if warm:
        s3_client.get_s3_client("store")

    def answers(name, port, *, timeout):
        assert timeout == 3.0
        assert port == urlsplit(store.url).port
        return ["8.8.8.8", BLOCKED] if name == host else ["8.8.8.8"]

    resolve = Mock(side_effect=answers)
    monkeypatch.setattr(net, "resolve", resolve)
    with pytest.raises(errors.S3EndpointNotAllowedError) as caught:
        storage_service.generate_presigned_url_for_role("store", "bucket", "private-key", USER)
    assert_denied(caught.value)
    resolve.assert_called_once_with(host, urlsplit(store.url).port, timeout=3.0)
    assert "private-key" not in caplog.text and "X-Amz-Signature" not in caplog.text
    assert store.lookups == ["store.test"]


def test_presign_is_checked_again_after_dns_change(store, monkeypatch, caplog):
    store.role["addressing_style"] = "virtual"
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", store.url)
    store.peer = "10.1.2.3"
    url = storage_service.generate_presigned_url_for_role("store", "bucket", "key", USER)
    assert urlsplit(url).hostname == "bucket.store.test"
    store.peer = "::ffff:169.254.169.254"
    with pytest.raises(errors.S3EndpointNotAllowedError) as caught:
        storage_service.generate_presigned_url_for_role("store", "bucket", "key", USER)
    assert_denied(caught.value)
    assert store.lookups == ["store.test", "bucket.store.test", "bucket.store.test"]
    assert "X-Amz-Signature" not in caplog.text
    assert len(store.requests) == 1


def test_presign_literal_skips_lookup(store, monkeypatch):
    store.role["endpoint_url"] = store.url.replace("store.test", "127.0.0.1")
    monkeypatch.setattr(net, "resolve", Mock(side_effect=AssertionError("unexpected DNS")))
    url = storage_service.generate_presigned_url_for_role("store", "bucket", "key", USER)
    assert urlsplit(url).hostname == "127.0.0.1"


@pytest.mark.parametrize("failure", ["empty", "gaierror", "timeout", "busy"])
def test_presign_dns_failures(store, monkeypatch, failure, caplog):
    s3_client.get_s3_client("store")
    release = threading.Event()
    slots = threading.BoundedSemaphore(1)
    monkeypatch.setattr(net, "_dns_slots", slots)

    def lookup(*args, **kwargs):
        if failure == "empty":
            return []
        if failure == "timeout":
            release.wait(6)
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("8.8.8.8", 80))]
        raise socket.gaierror("sensitive resolver detail")

    dns = Mock(side_effect=lookup)
    monkeypatch.setattr(socket, "getaddrinfo", dns)
    if failure == "busy":
        slots.acquire()
    try:
        with pytest.raises(errors.S3NetworkError) as caught:
            storage_service.generate_presigned_url_for_role("store", "bucket", "private-key", USER)
        assert (caught.value.code, caught.value.http_status) == ("EndpointConnectionError", 502)
        assert str(caught.value) == f"Could not connect to the storage endpoint ({store.url})"
        assert dns.call_count == (0 if failure == "busy" else 1)
        if failure == "timeout":
            assert not slots.acquire(blocking=False), "a timed-out worker still owns its slot"
        assert "private-key" not in caplog.text and "X-Amz-Signature" not in caplog.text
    finally:
        release.set()
        if failure != "busy":
            assert slots.acquire(timeout=2)
        slots.release()


@pytest.mark.parametrize(
    "setting,no_proxy,proxied,refused",
    [
        ("", "", True, False),
        ("none", "", True, True),
        ("listed", "", True, False),
        ("none", "bucket.store.test", True, True),
        ("none", "store.test", False, False),
    ],
)
def test_client_proxy_matches_transport_and_survives_cache(store, monkeypatch, setting, no_proxy, proxied, refused):
    import botocore.utils

    proxy = store.url.replace("store.test", "proxy.test")
    monkeypatch.setenv("HTTP_PROXY", proxy)
    monkeypatch.setenv("NO_PROXY", no_proxy)
    if no_proxy == "store.test":
        # Model exact-host exclusions on platforms where suffix matching would exempt both.
        monkeypatch.setattr(botocore.utils, "proxy_bypass", lambda host: host == urlsplit(store.url).netloc)
        assert botocore.utils.should_bypass_proxies(store.url)
        assert not botocore.utils.should_bypass_proxies(store.url.replace("store.test", "bucket.store.test"))
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", store.url if setting == "listed" else setting)
    store.role["addressing_style"] = "virtual"
    store.close = True
    if proxied:
        store.peer = BLOCKED  # This is the proxy's address, not the storage peer.
    proxies = Mock(wraps=botocore.utils.get_environ_proxies)
    monkeypatch.setattr(botocore.utils, "get_environ_proxies", proxies)
    client = client_for(store)
    session = client._endpoint.http_session
    target = store.url.replace("store.test", "bucket.store.test")
    assert session._proxy_config.proxy_url_for(target) == (proxy if proxied else None)
    if refused:
        with pytest.raises(errors.S3EndpointNotAllowedError) as caught:
            client.list_objects_v2(Bucket="bucket")
        assert_denied(caught.value, PROXY)
        assert not store.lookups
    else:
        conn = session._pool_classes_by_scheme["http"].ConnectionCls
        original = conn._new_conn
        calls = []

        def observed(self):
            calls.append(self.proxy is not None)
            return original(self)

        monkeypatch.setattr(conn, "_new_conn", observed)
        monkeypatch.setattr(s3_client, "_create_s3_client_from_role", lambda role: client)
        assert s3_client.get_s3_client("store") is client
        monkeypatch.setenv("NO_PROXY", "*" if proxied else "")
        assert s3_client.get_s3_client("store") is client
        assert session._proxy_config.proxy_url_for(target) == (proxy if proxied else None)
        client.list_objects_v2(Bucket="bucket")
        assert calls == [proxied, proxied]
        assert store.lookups == (["proxy.test", "proxy.test"] if proxied else ["store.test", "bucket.store.test"])
        if not proxied:
            store.peer = BLOCKED
            with pytest.raises(HTTPClientError) as caught:
                client.list_objects_v2(Bucket="bucket")
            assert_denied(caught.value)
    proxies.assert_called_once_with(store.url)


def test_https_proxy_denied_before_tunnel(store, monkeypatch):
    monkeypatch.setenv("NO_PROXY", "")
    monkeypatch.setenv("HTTPS_PROXY", store.url)
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "none")
    store.role["endpoint_url"] = store.url.replace("http:", "https:")
    with pytest.raises(errors.S3EndpointNotAllowedError) as caught:
        client_for(store).list_buckets()
    assert_denied(caught.value, PROXY)
    assert not store.lookups


@pytest.mark.parametrize("env", ["HTTP_PROXY", "HTTPS_PROXY"])
def test_proxy_warning_once_only_in_compatible_mode(store, monkeypatch, env, mocker):
    from another_s3_manager import main

    # Spy on the logger: caplog depends on logger state left by other suites.
    warning = mocker.spy(main.logger, "warning")
    # main binds load_config at import; give it the fixture role, not the real config file.
    monkeypatch.setattr(main, "load_config", lambda **kwargs: {"roles": [store.role]})
    monkeypatch.setenv(env, "http://proxy.test")
    main._check_and_log_role_settings()
    monkeypatch.setenv("ASM_ALLOWED_STORAGE_ORIGINS", "none")
    main._check_and_log_role_settings()
    monkeypatch.delenv("ASM_ALLOWED_STORAGE_ORIGINS")
    monkeypatch.setattr(config, "env_role_names", lambda: frozenset({"store"}))
    main._check_and_log_role_settings()
    messages = [call.args[0] % call.args[1:] if len(call.args) > 1 else call.args[0] for call in warning.call_args_list]
    assert sum("HTTP(S)_PROXY is set" in message for message in messages) == 1


@pytest.mark.parametrize("warm", [False, True])
def test_service_denial_is_a_warning_without_tracebacks(store, warm, caplog):
    store.close = True
    if warm:
        s3_client.get_s3_client("store")
    store.peer = BLOCKED
    with pytest.raises(errors.S3EndpointNotAllowedError) as caught:
        storage_service.list_buckets_for_role("store", USER)
    assert_denied(caught.value)
    records = [record for record in caplog.records if record.name == s3_client.__name__]
    assert [record.levelname for record in records] == ["WARNING"]
    assert records[0].exc_info is None
    assert "class=never-storage" in records[0].getMessage()
