"""SSH installer against an in-process asyncssh server (no real host needed)."""
import asyncio
import json
import warnings

with warnings.catch_warnings():
    warnings.simplefilter("ignore")
    import asyncssh

from cascade import remote

PASSWORD = "s3cret-Pw"


def _server(tmp_path, seen, exit_code=0, result=None):
    (tmp_path / "tmp").mkdir(exist_ok=True)

    class Srv(asyncssh.SSHServer):
        def begin_auth(self, username):
            seen["user"] = username
            return True

        def password_auth_supported(self):
            return True

        def validate_password(self, username, password):
            return password == PASSWORD

    async def handle(process):
        seen["cmd"] = process.command
        if "sudo -S" in process.command:
            seen["sudo_pw"] = (await process.stdin.readline()).rstrip("\n")
        seen["uploaded"] = (tmp_path / "tmp" / "cascade-install.sh").read_bytes()
        process.stderr.write("[cascade] packages\n[cascade] joining https://entry\n")
        process.stdout.write(json.dumps(result if result is not None else {"ok": True, "id": 1}) + "\n")
        process.exit(exit_code)

    return asyncssh.create_server(
        Srv, "127.0.0.1", 0, server_host_keys=[asyncssh.generate_private_key("ssh-ed25519")],
        process_factory=handle, sftp_factory=lambda chan: asyncssh.SFTPServer(chan, chroot=str(tmp_path)),
    )


def _run(tmp_path, user="deploy", password=PASSWORD, **kw):
    seen: dict = {}

    async def go():
        srv = await _server(tmp_path, seen, **kw)
        port = srv.sockets[0].getsockname()[1]
        job = remote.Job(exit_id=7, target=f"{user}@127.0.0.1")
        await remote._run(job, "127.0.0.1", port, user, password, "", "TOKEN-123")
        srv.close()
        return job

    return asyncio.run(go()), seen


def test_install_with_sudo(app_client, tmp_path):
    job, seen = _run(tmp_path)
    assert job.state == "ok", job.log
    assert seen["user"] == "deploy"
    assert seen["sudo_pw"] == PASSWORD  # sudo -S got the password on stdin
    assert "sudo -n bash /tmp/cascade-install.sh exit --join TOKEN-123 --json </dev/null" in seen["cmd"]
    assert seen["uploaded"] == remote.INSTALL_SH.read_bytes()
    assert job.host_key.startswith("SHA256:")
    assert "[cascade] joining https://entry" in job.log
    assert job.result == {"ok": True, "id": 1}
    assert all(PASSWORD not in line for line in job.log)
    assert job.finished


def test_install_as_root_has_no_sudo(app_client, tmp_path):
    job, seen = _run(tmp_path, user="root")
    assert job.state == "ok", job.log
    assert "sudo" not in seen["cmd"] and "sudo_pw" not in seen


def test_wrong_password(app_client, tmp_path):
    job, seen = _run(tmp_path, password="nope")
    assert job.state == "error"
    assert "логин, пароль или ключ" in job.error
    assert "cmd" not in seen


def test_installer_failure_reported(app_client, tmp_path):
    job, _ = _run(tmp_path, user="root", exit_code=1, result={"ok": False, "error": "join failed (token used)"})
    assert job.state == "error"
    assert job.error == "join failed (token used)"


def test_unreachable_host(app_client):
    async def go():
        job = remote.Job(exit_id=8, target="root@127.0.0.1")
        await remote._run(job, "127.0.0.1", 1, "root", "x", "", "T")
        return job

    job = asyncio.run(go())
    assert job.state == "error"
    assert any(w in job.error for w in ("отклонено", "Порт SSH не отвечает", "подключиться")), job.error


def test_install_endpoint_validation(app_client):
    c = app_client
    node = c.get("/api/node").json()
    node["public_host"] = "203.0.113.10"
    c.put("/api/node", json=node)
    e = c.post("/api/exits", json={"name": "X", "transport": "amneziawg"}).json()
    assert c.post(f"/api/exits/{e['id']}/install", json={"host": "1.2.3.4"}).status_code == 400  # no secret
    assert c.post(f"/api/exits/{e['id']}/install", json={"host": "root@1.2.3.4", "password": "x"}).status_code == 400
    assert c.get(f"/api/exits/{e['id']}/install").status_code == 404


def test_install_endpoint_passes_full_join_argument(app_client, monkeypatch):
    """Regression: the panel once passed the bare one-time token, install.sh needs the encoded blob."""
    import base64 as b64

    c = app_client
    node = c.get("/api/node").json()
    node["public_host"] = "203.0.113.10"
    c.put("/api/node", json=node)
    e = c.post("/api/exits", json={"name": "X", "transport": "amneziawg"}).json()

    got = {}

    def fake_start(exit_id, target, host, port, user, password, private_key, join_token):
        got.update(token=join_token, host=host, user=user)
        return remote.Job(exit_id=exit_id, target=target)

    monkeypatch.setattr(remote, "start", fake_start)
    r = c.post(f"/api/exits/{e['id']}/install", json={"host": "198.51.100.9", "password": "pw"})
    assert r.status_code == 200, r.text

    # decode exactly like install.sh: tr '_-' '/+', pad to 4, base64 -d, then jq .u/.t/.p/.x
    tok = got["token"].translate(str.maketrans("_-", "/+"))
    tok += "=" * (-len(tok) % 4)
    blob = json.loads(b64.b64decode(tok))
    assert blob["u"].startswith("http") and "203.0.113.10" in blob["u"]
    assert blob["x"] == "amneziawg" and "p" in blob
    # the one-time token inside is the one the panel accepts on /api/join
    assert c.post("/api/join", json={"token": blob["t"], "host": "198.51.100.9"}).status_code == 200
    # and it is the same argument the manual command carries
    assert got["token"] == e["join_command"].split("--join ")[1]
