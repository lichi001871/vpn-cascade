"""Install an exit node over SSH straight from the panel.

The panel uploads its own deploy/install.sh (same version as the entry), runs
`install.sh exit --join TOKEN --json` on the server and keeps the output for the UI.
The SSH password or key is held only in memory for the duration of the job: it is never
written to the database, the event log or the job log.
"""
from __future__ import annotations

import asyncio
import json
import shlex
import time
import warnings
from dataclasses import dataclass, field
from pathlib import Path

with warnings.catch_warnings():  # asyncssh still imports DSA support
    warnings.simplefilter("ignore")
    import asyncssh

INSTALL_SH = Path(__file__).resolve().parents[2] / "deploy" / "install.sh"
REMOTE_PATH = "/tmp/cascade-install.sh"
CONNECT_TIMEOUT = 20
RUN_TIMEOUT = 30 * 60  # the AmneziaWG module is built by DKMS, slow on small VPS
MAX_LOG_LINES = 3000


@dataclass
class Job:
    exit_id: int
    target: str
    state: str = "running"  # running | ok | error
    log: list[str] = field(default_factory=list)
    started: float = field(default_factory=time.time)
    finished: float | None = None
    host_key: str = ""
    error: str = ""
    result: dict | None = None

    def add(self, line: str) -> None:
        line = line.rstrip()
        if not line:
            return
        self.log.append(line[:1000])
        if len(self.log) > MAX_LOG_LINES:
            del self.log[: len(self.log) - MAX_LOG_LINES]

    def as_dict(self) -> dict:
        return {"exit_id": self.exit_id, "target": self.target, "state": self.state, "log": self.log,
                "started": self.started, "finished": self.finished, "host_key": self.host_key,
                "error": self.error, "result": self.result}


JOBS: dict[int, Job] = {}
_tasks: set[asyncio.Task] = set()


def running(exit_id: int) -> bool:
    j = JOBS.get(exit_id)
    return j is not None and j.state == "running"


def remote_command(user: str, join_token: str) -> str:
    """Shell command run on the server. Non-root users go through sudo: `sudo -v` reads the password
    from stdin once, the installer itself then runs with `sudo -n` and stdin closed."""
    run = f"bash {REMOTE_PATH} exit --join {shlex.quote(join_token)} --json </dev/null"
    if user == "root":
        cmd = run
    else:
        cmd = f"sudo -S -p '' -v && sudo -n {run}"
    return f"{cmd}; rc=$?; rm -f {REMOTE_PATH}; exit $rc"


def _friendly(e: BaseException, connected: bool = True) -> str:
    if isinstance(e, asyncssh.PermissionDenied):
        return "Сервер не принял логин, пароль или ключ"
    if isinstance(e, (asyncio.TimeoutError, TimeoutError)):
        if not connected:
            return ("Порт SSH не отвечает. Проверьте адрес и порт SSH; часто порт закрыт файрволом "
                    "в панели провайдера или SSH слушает другой порт")
        return "Сервер не ответил вовремя"
    if isinstance(e, ConnectionRefusedError):
        return "Соединение отклонено: на этом порту SSH не запущен"
    if isinstance(e, asyncssh.KeyImportError):
        return "Не удалось прочитать SSH-ключ (поддерживаются ключи OpenSSH и PEM без пароля или с паролем в поле «Пароль»)"
    if isinstance(e, OSError):
        return f"Не удалось подключиться: {e.strerror or e}"
    return f"{type(e).__name__}: {e}"


async def _install(job: Job, host: str, port: int, user: str, password: str, private_key: str,
                   join_token: str) -> None:
    keys = None
    if private_key.strip():
        keys = [asyncssh.import_private_key(private_key.strip(), passphrase=password or None)]
    job.add(f"Подключение к {user}@{host}:{port}…")
    async with asyncssh.connect(
        host, port=port, username=user, password=None if keys else (password or None), client_keys=keys,
        known_hosts=None,  # first contact with a fresh VPS: the key fingerprint is shown in the log instead
        agent_path=None, connect_timeout=CONNECT_TIMEOUT, login_timeout=CONNECT_TIMEOUT,
    ) as conn:
        hk = conn.get_server_host_key()
        job.host_key = hk.get_fingerprint("sha256") if hk else ""
        job.add(f"Подключено, ключ сервера {job.host_key}")
        async with conn.start_sftp_client() as sftp:
            await sftp.put(str(INSTALL_SH), REMOTE_PATH)
        job.add("Скрипт установки загружен, запуск…")

        proc = await conn.create_process(remote_command(user, join_token))
        if user != "root":
            proc.stdin.write((password or "") + "\n")
        proc.stdin.write_eof()

        out: list[str] = []

        async def pump(stream, sink) -> None:
            async for line in stream:
                sink(line)

        await asyncio.wait_for(asyncio.gather(pump(proc.stderr, job.add), pump(proc.stdout, out.append),
                                              proc.wait()), RUN_TIMEOUT)
        status = proc.exit_status

    for line in reversed(out):
        line = line.strip()
        if line.startswith("{"):
            try:
                job.result = json.loads(line)
            except ValueError:
                pass
            break
    if status == 0 and job.result and job.result.get("ok"):
        job.state = "ok"
        job.add("Готово: выход установлен и подключён")
    else:
        job.state = "error"
        job.error = (job.result or {}).get("error") or (
            "sudo не принял пароль" if user != "root" and any("incorrect password" in x or "Sorry" in x for x in job.log[-5:])
            else f"установка завершилась с кодом {status}")
        job.add("Ошибка: " + job.error)


async def _run(job: Job, *args) -> None:
    try:
        await _install(job, *args)
    except Exception as e:  # noqa: BLE001
        job.state, job.error = "error", _friendly(e, connected=bool(job.host_key))
        job.add("Ошибка: " + job.error)
    finally:
        job.finished = time.time()
        try:
            from .db import session_scope
            from .state import log

            with session_scope() as s:
                text = "установлен" if job.state == "ok" else f"не установлен: {job.error}"
                log(s, "exit", f"Установка выхода по SSH на {job.target}: {text}")
        except Exception:  # noqa: BLE001
            pass


def start(exit_id: int, target: str, host: str, port: int, user: str, password: str, private_key: str,
          join_token: str) -> Job:
    job = JOBS[exit_id] = Job(exit_id=exit_id, target=target)
    t = asyncio.get_running_loop().create_task(_run(job, host, port, user, password, private_key, join_token))
    _tasks.add(t)
    t.add_done_callback(_tasks.discard)
    return job
