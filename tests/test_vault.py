import pytest

from filesystem_app.errors import FsError
from filesystem_app.vault import Pending, Vault


class Fake:
    def __init__(self, *answers):
        self.answers = list(answers)
        self.calls = []

    def __call__(self, method, path, body=None):
        self.calls.append((method, path, body))
        return self.answers.pop(0)


def vault(tmp_path, *answers, clock=None):
    t = [0.0]
    return (Vault("http://x", "awsk_k", Pending(str(tmp_path)), call=Fake(*answers),
                  sleep=lambda s: t.__setitem__(0, t[0] + s), clock=clock or (lambda: t[0])))


def test_unconfigured_vault_fails_closed(tmp_path):
    v = Vault("", "", Pending(str(tmp_path)))
    with pytest.raises(FsError) as e:
        v.acquire("s", "r")
    assert e.value.code == "vault_forbidden"


def test_gate_off_returns_value_immediately(tmp_path):
    v = vault(tmp_path, (200, {"status": "approved", "request_id": "r1", "value": "pw"}))
    assert v.acquire("s", "why") == "pw"
    m, p, body = v._call.calls[0]
    assert (m, p) == ("POST", "/secrets/s/read") and body["max_wait_s"] == 0 and body["scope"] == "one_shot"


def test_pending_then_approved_persists_then_forgets(tmp_path):
    seen = []
    v = vault(tmp_path, (200, {"status": "pending", "request_id": "r9"}),
              (200, {"status": "pending"}), (200, {"status": "approved", "value": "pw"}))
    assert v.acquire("s", "why", on_pending=seen.append) == "pw"
    assert seen and v.pending.get("s\x00why") == ""


def test_timeout_keeps_request_and_next_call_resumes_without_reasking(tmp_path):
    v = vault(tmp_path, (200, {"status": "pending", "request_id": "r9"}))
    with pytest.raises(FsError) as e:
        v.acquire("s", "why", max_wait_s=0)
    assert e.value.code == "approval_pending" and v.pending.get("s\x00why") == "r9"
    v2 = Vault("http://x", "k", v.pending, call=Fake((200, {"status": "approved", "value": "pw"})))
    assert v2.acquire("s", "why") == "pw"
    assert [c[0] for c in v2._call.calls] == ["GET"]  # resumed, no new POST


@pytest.mark.parametrize("answers,code", [
    ([(403, {"detail": "'s' was denied by the human."})], "approval_denied"),
    ([(403, {"detail": "the request for 's' expired with no answer."})], "approval_expired"),
    ([(404, {"detail": "secret not found"})], "secret_missing"),
    ([(401, {"detail": "invalid key"})], "vault_forbidden"),
    ([(403, {"detail": "route not in key scope"})], "vault_forbidden"),
    ([(503, {"detail": "no store"})], "vault_unavailable"),
    ([(500, {"detail": "boom"})], "vault_unavailable"),
    ([(200, {"status": "denied", "request_id": "r"})], "approval_denied"),
    ([(200, {"status": "expired", "request_id": "r"})], "approval_expired"),
    ([(200, {"status": "weird"})], "vault_unavailable"),
    ([(200, {"status": "approved", "value": ""})], "approval_expired"),
])
def test_vault_failures_are_distinct(tmp_path, answers, code):
    with pytest.raises(FsError) as e:
        vault(tmp_path, *answers).acquire("s", "why")
    assert e.value.code == code


def test_stale_pending_id_is_dropped_and_reasked(tmp_path):
    v = vault(tmp_path, (404, {}), (200, {"status": "approved", "value": "pw"}))
    v.pending.remember("s\x00why", "old")
    assert v.acquire("s", "why") == "pw"
    assert [c[0] for c in v._call.calls] == ["GET", "POST"]


def test_resume_error_and_poll_error(tmp_path):
    v = vault(tmp_path, (403, {"detail": "'s' was denied by the human."}))
    v.pending.remember("s\x00w", "r")
    with pytest.raises(FsError) as e:
        v.acquire("s", "w")
    assert e.value.code == "approval_denied" and v.pending.get("s\x00w") == ""
    v = vault(tmp_path, (200, {"status": "pending", "request_id": "r"}), (403, {"detail": "expired"}))
    with pytest.raises(FsError) as e:
        v.acquire("s", "w")
    assert e.value.code == "approval_expired"


def test_pending_store_tolerates_garbage(tmp_path):
    (tmp_path / "pending.json").write_text("zzz")
    p = Pending(str(tmp_path))
    assert p.get("x") == ""
    p.remember("x", "1")
    p.forget("x")
    p.forget("x")
    assert p.get("x") == ""


def test_pending_approval_is_not_shared_between_test_and_mount(tmp_path):
    v = vault(tmp_path, (200, {"status": "pending", "request_id": "rt"}),
              (200, {"status": "pending", "request_id": "rm"}))
    for reason in ("test it", "mount it"):
        with pytest.raises(FsError):
            v.acquire("s", reason, max_wait_s=0)
    assert v.pending.get("s\x00test it") == "rt" and v.pending.get("s\x00mount it") == "rm"
    assert [c[0] for c in v._call.calls] == ["POST", "POST"]
