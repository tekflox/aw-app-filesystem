import json
import os
import stat

import pytest

from filesystem_app import errors, models
from filesystem_app.store import Store


def base(**kw):
    d = {"name": "docs", "protocol": "sftp", "host": "files.example.com", "username": "bob",
         "secret": "sftp_bob", "remote_root": "/srv"}
    d.update(kw)
    return d


def test_scrub_removes_values_urls_pem_and_kv():
    out = errors.scrub("dial ftp://bob:hunter2@host failed password=abc123 and hunter2 "
                       "-----BEGIN OPENSSH PRIVATE KEY-----\nAAAA\n-----END OPENSSH PRIVATE KEY-----",
                       ["hunter2"])
    assert "hunter2" not in out and "abc123" not in out and "AAAA" not in out
    assert len(errors.scrub("x" * 5000)) == 400


@pytest.mark.parametrize("text,code", [
    ("ssh: handshake failed: knownhosts: key mismatch", "host_key_mismatch"),
    ("x509: certificate signed by unknown authority", "tls_cert_invalid"),
    ("ssh: unable to authenticate, attempted methods [none password]", "auth_failed"),
    ("530 Login incorrect", "auth_failed"),
    ("The attempted logon is invalid. This is either due to a bad username", "auth_failed"),
    ("InvalidAccessKeyId: the key does not exist", "auth_failed"),
    ("NoSuchBucket: the bucket does not exist", "remote_not_found"),
    ("STATUS_BAD_NETWORK_NAME", "remote_not_found"),
    ("AccessDenied: Access Denied", "permission_denied"),
    ("dial tcp 10.0.0.1:22: connect: connection refused", "connection_refused"),
    ("dial tcp: lookup nosuch.invalid: no such host", "dns"),
    ("i/o timeout", "timeout"),
    ("something odd", "remote_failed"),
])
def test_classify_codes(text, code):
    assert errors.classify(text).code == code


def test_classify_mounting_default_and_status():
    e = errors.classify("", mounting=True)
    assert e.code == "mount_failed" and e.status == 502 and e.as_dict()["code"] == "mount_failed"


def test_validate_happy_paths_per_protocol():
    assert models.validate(base())["port"] == 22
    ftp = models.validate(base(name="f", protocol="ftp"))
    assert ftp["tls"] == "explicit" and ftp["port"] == 21
    s3 = models.validate({"name": "b", "protocol": "s3", "secret": "k", "remote_root": "/bkt/pre/",
                          "endpoint": "https://s3.example.com", "region": "eu-1"})
    assert s3["remote_root"] == "bkt/pre" and s3["host"] == ""
    smb = models.validate(base(name="w", protocol="smb", remote_root="share", smb_identity_ack=True))
    assert smb["smb_identity_ack"] is True and smb["port"] == 445


@pytest.mark.parametrize("patch,field", [
    ({"password": "x"}, "password"), ({"key_pem": "x"}, "key_pem"), ({"name": "Bad Name"}, "name"),
    ({"name": ".."}, "name"), ({"protocol": "nfs"}, "protocol"), ({"secret": "has space"}, "secret"),
    ({"host": "http://x"}, "host"), ({"port": "abc"}, "port"), ({"port": 70000}, "port"),
    ({"remote_root": "/a/../b"}, "remote_root"), ({"auth": "token"}, "auth"),
    ({"ca_pem": "nope"}, "ca_pem"), ({"username": ""}, "username"), ({"host_key": "x"}, "host_key"),
    ({"host_key": {"type": "ssh-ed25519", "key": "AAAA", "fingerprint": "x"}}, "host_key"),
])
def test_validate_rejects(patch, field):
    with pytest.raises(errors.FsError) as ei:
        models.validate(base(**patch))
    assert ei.value.field == field


def test_validate_rejects_non_object_and_wrong_types():
    for bad in ("x", None, [1]):
        with pytest.raises(errors.FsError):
            models.validate(bad)
    with pytest.raises(errors.FsError):
        models.validate(base(host=5))


def test_cleartext_and_smb_acks_are_required():
    with pytest.raises(errors.FsError) as e:
        models.validate(base(name="f", protocol="ftp", tls="none"))
    assert e.value.code == "cleartext_ack_required"
    assert models.validate(base(name="f", protocol="ftp", tls="none", cleartext_ack=True))["cleartext_ack"]
    with pytest.raises(errors.FsError) as e:
        models.validate({"name": "b", "protocol": "s3", "secret": "k", "remote_root": "b",
                         "endpoint": "http://minio:9000"})
    assert e.value.code == "cleartext_ack_required"
    with pytest.raises(errors.FsError) as e:
        models.validate(base(name="w", protocol="smb", remote_root="share"))
    assert e.value.code == "smb_identity_ack_required"
    with pytest.raises(errors.FsError):
        models.validate({"name": "b", "protocol": "s3", "secret": "k", "remote_root": "b",
                         "endpoint": "ftp://x"})
    with pytest.raises(errors.FsError):
        models.validate({"name": "b", "protocol": "s3", "secret": "k", "remote_root": "b", "region": "a b"})
    with pytest.raises(errors.FsError):
        models.validate(base(name="f", protocol="ftp", tls="rot13"))


def test_audience_survives_only_unwidened_edit():
    first = models.validate(base())
    first["audience"] = {"digest": "d"}
    assert models.validate(base(), first)["audience"] == {"digest": "d"}
    assert models.validate(base(host="other.example.com"), first)["audience"] is None
    assert models.validate(base(remote_root="/etc"), first)["audience"] is None


def test_store_roundtrip_perms_and_errors(tmp_path):
    s = Store(str(tmp_path))
    assert s.list() == []
    d = models.validate(base())
    s.create(d)
    assert stat.S_IMODE(os.stat(s.path).st_mode) == 0o600
    assert '"password":' not in open(s.path).read()
    with pytest.raises(errors.FsError) as e:
        s.create(d)
    assert e.value.code == "exists"
    assert s.get("docs")["host"] == "files.example.com"
    s.update("docs", host="h2.example.com")
    assert Store(str(tmp_path)).list()[0]["host"] == "h2.example.com"
    s.replace("docs", {**d, "port": 2222})
    with pytest.raises(errors.FsError):
        s.replace("docs", {**d, "name": "other"})
    with pytest.raises(errors.FsError):
        s.replace("nope", d)
    with pytest.raises(errors.FsError):
        s.update("nope", a=1)
    s.delete("docs")
    for fn in (lambda: s.get("docs"), lambda: s.delete("docs")):
        with pytest.raises(errors.FsError) as e:
            fn()
        assert e.value.code == "not_found"


def test_store_refuses_to_overwrite_unreadable_file(tmp_path):
    p = tmp_path / "definitions.json"
    p.write_text("{not json")
    s = Store(str(tmp_path))
    with pytest.raises(errors.FsError):
        s.create(models.validate(base()))
    assert p.read_text() == "{not json"
    p.write_text(json.dumps([1]))
    assert s.list() == []
