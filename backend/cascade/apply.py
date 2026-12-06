"""Write rendered configs and reload services. Keeps the previous version for rollback.

In dry-run mode (CASCADE_DRY_RUN=1) files go to data_dir/render and no command is run.
"""
from __future__ import annotations

import os
import shutil
import subprocess
import tempfile
import threading
from dataclasses import dataclass, field
from pathlib import Path

from sqlalchemy.orm import Session

from .config import settings
from .render import render_all
from .state import log

_lock = threading.Lock()


@dataclass
class ApplyResult:
    ok: bool
    changed: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def as_dict(self) -> dict:
        return {"ok": self.ok, "changed": self.changed, "errors": self.errors, "warnings": self.warnings}


def _targets() -> dict[str, Path]:
    if settings.dry_run:
        d = settings.render_dir
        return {"awg": d / "awg0.conf", "links": d / "links.json", "nft": d / "cascade.nft",
                "dnsmasq": d / "dnsmasq-cascade.conf", "singbox": d / "sing-box.json"}
    return {"awg": settings.awg_conf, "links": settings.links_conf, "nft": settings.nft_conf,
            "dnsmasq": settings.dnsmasq_conf, "singbox": settings.singbox_conf}


def _run(cmd: list[str] | str, shell: bool = False) -> tuple[bool, str]:
    try:
        p = subprocess.run(cmd, shell=shell, capture_output=True, text=True, timeout=60,
                           executable="/bin/bash" if shell else None)
    except Exception as e:  # noqa: BLE001
        return False, str(e)
    return p.returncode == 0, (p.stdout + p.stderr).strip()


def _prev(path: Path) -> Path:
    """Backup location. Not next to the file: dnsmasq reads every file in /etc/dnsmasq.d,
    so a cascade.conf.prev there would be loaded too and break the service."""
    return settings.data_dir / "prev" / (path.name + ".prev")


def _write(path: Path, text: str) -> bool:
    """Atomic write with a backup in data_dir/prev. Returns True when content changed."""
    path.parent.mkdir(parents=True, exist_ok=True)
    legacy = path.with_name(path.name + ".prev")  # left by 0.1.0
    if legacy.exists():
        legacy.unlink()
    if path.exists() and path.read_text(encoding="utf-8") == text:
        return False
    if path.exists():
        _prev(path).parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(path, _prev(path))
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".cascade-")
    with os.fdopen(fd, "w", encoding="utf-8") as f:
        f.write(text)
    os.chmod(tmp, 0o600)
    os.replace(tmp, path)
    return True


def _restore(path: Path) -> None:
    prev = _prev(path)
    if prev.exists():
        shutil.copy2(prev, path)


# validate before switching; reload after writing
CHECK = {
    "nft": lambda p: ["nft", "-c", "-f", str(p)],
    "singbox": lambda p: ["sing-box", "check", "-c", str(p)],
    "dnsmasq": lambda p: ["dnsmasq", "--test", f"--conf-file={p}"],
}
RELOAD = {
    "awg": "awg syncconf awg0 <(awg-quick strip awg0) || systemctl restart awg-quick@awg0",
    "links": "/usr/local/sbin/cascade-links {path}",
    "nft": "nft -f {path}",
    "dnsmasq": "systemctl restart dnsmasq",  # restart also empties the cache so sets get refilled
    "singbox": "systemctl restart sing-box",
}
ORDER = ["awg", "links", "singbox", "nft", "dnsmasq"]


def apply(s: Session, reason: str = "") -> ApplyResult:
    with _lock:
        files = render_all(s)
        warnings = [w for w in files.pop("_warnings").splitlines() if w]
        targets = _targets()
        res = ApplyResult(ok=True, warnings=warnings)

        if not settings.dry_run:
            # validate new versions in temp files first
            for name, check in CHECK.items():
                with tempfile.NamedTemporaryFile("w", suffix="-" + name, delete=False, encoding="utf-8") as f:
                    f.write(files[name])
                    tmp = f.name
                ok, out = _run(check(tmp))
                os.unlink(tmp)
                if not ok:
                    res.ok = False
                    res.errors.append(f"{name}: проверка не прошла: {out[-2000:]}")
            if not res.ok:
                log(s, "apply", f"Применение отменено ({reason}): " + "; ".join(res.errors))
                return res

        for name in ORDER:
            if _write(targets[name], files[name]):
                res.changed.append(name)

        if not settings.dry_run:
            for name in ORDER:
                if name not in res.changed:
                    continue
                ok, out = _run(RELOAD[name].format(path=targets[name]), shell=True)
                if not ok:
                    res.ok = False
                    res.errors.append(f"{name}: {out[-2000:]}")
                    _restore(targets[name])
                    _run(RELOAD[name].format(path=targets[name]), shell=True)

        text = f"Применено ({reason or 'вручную'}): изменены {', '.join(res.changed) or 'ничего'}"
        if res.errors:
            text += "; ошибки: " + "; ".join(res.errors)
        log(s, "apply", text)
        return res


def preview(s: Session) -> dict[str, str]:
    return render_all(s)
