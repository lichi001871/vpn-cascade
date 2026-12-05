"""Single admin account, signed session cookie, plus API token for automation (Authorization: Bearer)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import time

from fastapi import Depends, HTTPException, Request
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy.orm import Session

from .db import get_session
from .state import kv_get, kv_set

COOKIE = "cascade_session"
SESSION_TTL = 7 * 24 * 3600
_fail: dict[str, list[float]] = {}


def hash_password(pw: str, salt: bytes | None = None) -> str:
    salt = salt or secrets.token_bytes(16)
    h = hashlib.scrypt(pw.encode(), salt=salt, n=2**14, r=8, p=1, dklen=32)
    return "scrypt$" + base64.b64encode(salt).decode() + "$" + base64.b64encode(h).decode()


def check_password(pw: str, stored: str) -> bool:
    try:
        _, salt, h = stored.split("$")
    except ValueError:
        return False
    return hmac.compare_digest(hash_password(pw, base64.b64decode(salt)), stored)


def secret(s: Session) -> str:
    v = kv_get(s, "secret")
    if not v:
        v = secrets.token_urlsafe(48)
        kv_set(s, "secret", v)
    return v


def set_admin(s: Session, login: str, password: str) -> None:
    kv_set(s, "admin", {"login": login, "pw": hash_password(password), "ver": secrets.token_hex(4)})


def ensure_api_token(s: Session) -> str:
    v = kv_get(s, "api_token")
    if not v:
        v = secrets.token_urlsafe(32)
        kv_set(s, "api_token", v)
    return v


def _rate_limited(ip: str) -> bool:
    now = time.time()
    hits = [t for t in _fail.get(ip, []) if now - t < 600]
    _fail[ip] = hits
    return len(hits) >= 10


def login(s: Session, request: Request, login_: str, password: str) -> str:
    ip = request.client.host if request.client else "?"
    if _rate_limited(ip):
        raise HTTPException(429, "Слишком много попыток, подождите 10 минут")
    admin = kv_get(s, "admin")
    if not admin or admin["login"] != login_ or not check_password(password, admin["pw"]):
        _fail.setdefault(ip, []).append(time.time())
        raise HTTPException(401, "Неверный логин или пароль")
    return URLSafeTimedSerializer(secret(s), salt="session").dumps({"u": login_, "v": admin["ver"]})


def require_admin(request: Request, s: Session = Depends(get_session)) -> str:
    authz = request.headers.get("authorization", "")
    if authz.lower().startswith("bearer "):
        tok = kv_get(s, "api_token")
        if tok and hmac.compare_digest(authz[7:].strip(), tok):
            return "api"
        raise HTTPException(401, "Неверный токен")
    raw = request.cookies.get(COOKIE)
    if not raw:
        raise HTTPException(401, "Требуется вход")
    try:
        data = URLSafeTimedSerializer(secret(s), salt="session").loads(raw, max_age=SESSION_TTL)
    except BadSignature:
        raise HTTPException(401, "Сессия истекла") from None
    admin = kv_get(s, "admin") or {}
    if data.get("v") != admin.get("ver"):
        raise HTTPException(401, "Сессия отозвана")
    return data["u"]
