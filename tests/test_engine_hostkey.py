import json
import subprocess

import pytest

from filesystem_app import engine, hostkey
from filesystem_app.errors import FsError

HK = {"type": "ssh-ed25519", "key": "AAAAC3NzaC1lZDI1NTE5AAAAIAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
      "fingerprint": "SHA256:abc"}


def fake_run(rc=0, out="OBSCURED"):
    def run(cmd, **kw):
        return subprocess.CompletedProcess(cmd, rc, stdout=out, stderr="")
    return run


def d(**kw):
    base = {"name": "n", "protocol": "sftp", "host": "h.example", "port": 22, "username": "u",
            "auth": "password", "host_key": HK, "remote_root": "/srv", "ca_pem": "",
            "secret": "s", "cleartext_ack": False, "smb_identity_ack": False}
    base.update(kw)
    return base


def test_sftp_password_env_pins_key_and_skips_links(tmp_path):
    p = engine.build(d(), "pw", str(tmp_path), run=fake_run())
    e = p.env
    assert e["RCLONE_CONFIG_R_TYPE"] == "sftp" and e["RCLONE_CONFIG_R_PASS"] == "OBSCURED"
    assert e["RCLONE_CONFIG_R_SKIP_LINKS"] == "true" and e["RCLONE_CONFIG_R_KEY_USE_AGENT"] == "false"
    kh = p.files[e["RCLONE_CONFIG_R_KNOWN_HOSTS_FILE"]]
    assert kh.startswith("h.example ssh-ed25519 ")
    assert p.remote == "R:/srv" and "pw" in p.secrets and "OBSCURED" in p.secrets
    assert "AW_VAULT_KEY" not in e and e["RCLONE_CONFIG"] == "/dev/null"


def test_sftp_nondefault_port_known_hosts_form_and_key_auth(tmp_path):
    p = engine.build(d(port=2222, auth="key"), "-----BEGIN OPENSSH PRIVATE KEY-----\nAB\n-----END OPENSSH PRIVATE KEY-----\n",
                     str(tmp_path), run=fake_run())
    assert next(iter(p.files.values())).startswith("[h.example]:2222 ")
    assert "\\n" in p.env["RCLONE_CONFIG_R_KEY_PEM"] and "\n" not in p.env["RCLONE_CONFIG_R_KEY_PEM"]
    assert "RCLONE_CONFIG_R_PASS" not in p.env


def test_sftp_requires_pin_and_pem(tmp_path):
    with pytest.raises(FsError) as e:
        engine.build(d(host_key=None), "pw", str(tmp_path), run=fake_run())
    assert e.value.code == "host_key_required"
    with pytest.raises(FsError) as e:
        engine.build(d(auth="key"), "just a password", str(tmp_path), run=fake_run())
    assert e.value.code == "secret_malformed"


def test_ftp_modes(tmp_path):
    ftp = d(protocol="ftp", tls="explicit", port=21)
    e = engine.build(ftp, "pw", str(tmp_path), run=fake_run()).env
    assert e["RCLONE_CONFIG_R_EXPLICIT_TLS"] == "true" and e["RCLONE_CONFIG_R_NO_CHECK_CERTIFICATE"] == "false"
    e = engine.build({**ftp, "tls": "implicit"}, "pw", str(tmp_path), run=fake_run()).env
    assert e["RCLONE_CONFIG_R_TLS"] == "true"
    with pytest.raises(FsError) as err:
        engine.build({**ftp, "tls": "none"}, "pw", str(tmp_path), run=fake_run())
    assert err.value.code == "cleartext_ack_required"
    e = engine.build({**ftp, "tls": "none", "cleartext_ack": True}, "pw", str(tmp_path), run=fake_run()).env
    assert "RCLONE_CONFIG_R_EXPLICIT_TLS" not in e and "RCLONE_CONFIG_R_TLS" not in e


def test_s3_secret_json_and_providers(tmp_path):
    s3 = d(protocol="s3", endpoint="https://s3.example", region="r1", remote_root="bkt/p")
    sec = json.dumps({"access_key_id": "AK", "secret_access_key": "SK", "session_token": "TK"})
    p = engine.build(s3, sec, str(tmp_path), run=fake_run())
    assert p.env["RCLONE_CONFIG_R_PROVIDER"] == "Other" and p.env["RCLONE_CONFIG_R_SESSION_TOKEN"] == "TK"
    assert p.remote == "R:bkt/p" and "SK" in p.secrets
    aws = engine.build({**s3, "endpoint": ""}, sec, str(tmp_path), run=fake_run())
    assert aws.env["RCLONE_CONFIG_R_PROVIDER"] == "AWS" and "RCLONE_CONFIG_R_ENDPOINT" not in aws.env
    for bad in ("not json", json.dumps({"access_key_id": "x"}), "[1]"):
        with pytest.raises(FsError) as e:
            engine.build(s3, bad, str(tmp_path), run=fake_run())
        assert e.value.code == "secret_malformed"


def test_smb_requires_ack_and_sets_domain(tmp_path):
    smb = d(protocol="smb", port=445, domain="CORP", remote_root="share")
    with pytest.raises(FsError) as e:
        engine.build(smb, "pw", str(tmp_path), run=fake_run())
    assert e.value.code == "smb_identity_ack_required"
    p = engine.build({**smb, "smb_identity_ack": True}, "pw", str(tmp_path), run=fake_run())
    assert p.env["RCLONE_CONFIG_R_DOMAIN"] == "CORP" and p.remote == "R:share"


def test_ca_pem_sets_ssl_cert_file(tmp_path):
    p = engine.build(d(protocol="ftp", tls="explicit", ca_pem="PEM"), "pw", str(tmp_path), run=fake_run())
    assert p.files[p.env["SSL_CERT_FILE"]] == "PEM\n"


def test_obscure_failure_and_commands(tmp_path):
    with pytest.raises(FsError):
        engine.obscure("x", run=fake_run(rc=1))
    p = engine.build(d(), "pw", str(tmp_path), run=fake_run())
    assert "--read-only" in engine.mount_command(p, "/m") and "--allow-other" in engine.mount_command(p, "/m")
    assert engine.test_command(p)[:3] == ["rclone", "lsf", "R:/srv"]


def test_hostkey_fetch_prefers_ed25519(monkeypatch):
    out = "h ssh-rsa RSAKEY\nh ssh-ed25519 EDKEY00000000000\nh bogus-type X\n"

    def run(cmd, **kw):
        if cmd[0] == "ssh-keyscan":
            return subprocess.CompletedProcess(cmd, 0, stdout=out, stderr="")
        return subprocess.CompletedProcess(cmd, 0, stdout="256 SHA256:fp host (ED25519)\n", stderr="")
    r = hostkey.fetch("h", 22, run)
    assert r["type"] == "ssh-ed25519" and r["fingerprint"] == "SHA256:fp" and r["also_offered"] == ["ssh-rsa"]


def test_hostkey_errors():
    ok = lambda cmd, **kw: subprocess.CompletedProcess(cmd, 0, stdout="", stderr="")  # noqa: E731
    with pytest.raises(FsError) as e:
        hostkey.fetch("h", 22, ok)
    assert e.value.code == "connection_refused"
    for host, port in (("bad host", 22), ("h", 0)):
        with pytest.raises(FsError):
            hostkey.fetch(host, port, ok)

    def slow(cmd, **kw):
        raise subprocess.TimeoutExpired(cmd, 1)
    with pytest.raises(FsError) as e:
        hostkey.fetch("h", 22, slow)
    assert e.value.code == "timeout"

    def badfp(cmd, **kw):
        if cmd[0] == "ssh-keyscan":
            return subprocess.CompletedProcess(cmd, 0, stdout="h ssh-ed25519 KEY\n", stderr="")
        return subprocess.CompletedProcess(cmd, 1, stdout="", stderr="")
    with pytest.raises(FsError):
        hostkey.fetch("h", 22, badfp)
