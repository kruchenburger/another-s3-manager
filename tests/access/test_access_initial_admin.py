from concurrent.futures import ThreadPoolExecutor
from threading import Barrier, get_ident

from another_s3_manager.access import passwords, users


def test_concurrent_first_load_hashes_before_lock_and_seeds_once(monkeypatch):
    ready = Barrier(2)
    hashed = set()
    locked = set()
    begin = users.begin_write

    def hash_before_write(password):
        assert password == "admin123"
        # Both callers must reach hashing before either can start a write.
        ready.wait(timeout=10)
        hashed.add(get_ident())
        return f"hash-{get_ident()}"

    def lock_after_hash(session):
        assert get_ident() in hashed
        locked.add(get_ident())
        begin(session)

    monkeypatch.setattr(passwords, "hash_password", hash_before_write)
    monkeypatch.setattr(users, "begin_write", lock_after_hash)
    with ThreadPoolExecutor(max_workers=2) as pool:
        first, second = pool.submit(users.load_users), pool.submit(users.load_users)
        results = [first.result(timeout=15), second.result(timeout=15)]
    assert len(locked) == 2
    assert users.count_users() == 1
    (stored,) = users.get_all_users()
    assert stored["password_hash"] in {f"hash-{worker}" for worker in hashed}
    for result in results:
        (admin,) = result["users"]
        assert admin["username"] == "admin"
        assert admin["is_admin"] is True
        assert admin["password_set_via"] == "env"
        for field in ("id", "auth_generation", "password_hash"):
            assert admin[field] == stored[field]
